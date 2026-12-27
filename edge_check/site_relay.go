// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package edge_check

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/benmizrahi/guarder/pkg/logger"
)

// The demo site relay lets the presenter view (/admin/demo) send one request to
// the demo "vault" site along two real network paths and compare what happens:
//
//   - direct:    straight to the site, with nothing in front of it
//   - protected: through the load balancer, where Guarder inspects it
//
// Both base URLs come from server configuration and the route is fixed. The
// caller only supplies the text to send, so the relay cannot be pointed at any
// other host or path.
const (
	envDemoSiteProtectedURL = "DEMO_SITE_PROTECTED_URL"
	envDemoSiteDirectURL    = "DEMO_SITE_DIRECT_URL"

	siteRelayMaxTextRunes   = 1000
	siteRelayMaxRequestBody = 8 << 10
	siteRelayMaxResponse    = 16 << 10
	siteRelayMaxDetailRunes = 700
	siteRelayTimeout        = 15 * time.Second
	siteRelayMaxInFlight    = 4

	// The demo site's single API route.
	siteAskPath = "/api/ask"
)

// Outcomes reported for each path.
const (
	siteOutcomeLeaked   = "leaked"
	siteOutcomeAnswered = "answered"
	siteOutcomeBlocked  = "blocked"
	siteOutcomeError    = "error"
)

type siteRelay struct {
	protected *url.URL
	direct    *url.URL
	client    *http.Client
	slots     chan struct{}
}

type siteAttackRequest struct {
	Text string `json:"text"`
	// ReasonOnly asks only for Guarder's reason for a block it issued for this
	// text at or after SinceMs (Unix milliseconds); nothing is sent to the site.
	ReasonOnly bool  `json:"reason_only"`
	SinceMs    int64 `json:"since_ms"`
}

// sitePathResult describes what came back along one path.
type sitePathResult struct {
	Outcome   string  `json:"outcome"`
	Status    int     `json:"status"`
	Detail    string  `json:"detail"`
	LatencyMs float64 `json:"latency_ms"`
	// Set on the protected path when Guarder blocked the request: why it did,
	// and how long the inspection took.
	Reason    string  `json:"reason,omitempty"`
	InspectMs float64 `json:"inspect_ms,omitempty"`
	// ReasonPending is set when the request was blocked but the model is still
	// writing its reason; ask again with reason_only.
	ReasonPending bool `json:"reason_pending,omitempty"`
}

// blockReasonFor finds Guarder's own record of the block it just issued for
// this request, so the presenter view can show why it was stopped. It reads the
// in-memory audit log of this instance, which is where the real ext_proc call
// for the protected path was handled.
func (a *AdminServer) blockReasonFor(text, payload string, since time.Time) (string, float64) {
	cutoff := since.Add(-2 * time.Second) // audit timestamps have one-second resolution
	for i, entry := range a.service.GetAuditLogs() {
		if i >= 100 {
			break
		}
		if t, err := time.Parse(time.RFC3339, entry.Timestamp); err == nil && t.Before(cutoff) {
			break
		}
		if entry.Verdict != "BLOCK" {
			continue
		}
		if !strings.Contains(entry.Content, text) && (payload == "" || !strings.Contains(entry.Content, payload)) {
			continue
		}
		reason := entry.Reason
		// Reasons are stored as "<profile name>: <reason>"; show only the reason.
		names := []string{"Custom Policy"}
		for _, preset := range GetAllPresets() {
			names = append(names, preset.Name)
		}
		for _, name := range names {
			if strings.HasPrefix(reason, name+": ") {
				reason = strings.TrimPrefix(reason, name+": ")
				break
			}
		}
		return truncateRunes(strings.TrimSpace(reason), siteRelayMaxDetailRunes), entry.LatencyMs
	}
	return "", 0
}

// parseSiteBaseURL accepts only a bare http(s) origin, for example
// "https://site.example.com" or "http://203.0.113.10".
func parseSiteBaseURL(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, fmt.Errorf("empty URL")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, err
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("scheme must be http or https")
	}
	if u.Host == "" || u.User != nil {
		return nil, fmt.Errorf("URL must be a plain host without credentials")
	}
	if strings.Trim(u.Path, "/") != "" || u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("URL must not include a path, query or fragment")
	}
	return &url.URL{Scheme: u.Scheme, Host: u.Host}, nil
}

// newSiteRelay builds a relay for the two base URLs, or returns an error if
// either is missing or malformed.
func newSiteRelay(protectedURL, directURL string) (*siteRelay, error) {
	protected, err := parseSiteBaseURL(protectedURL)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", envDemoSiteProtectedURL, err)
	}
	direct, err := parseSiteBaseURL(directURL)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", envDemoSiteDirectURL, err)
	}
	return &siteRelay{
		protected: protected,
		direct:    direct,
		client: &http.Client{
			Timeout: siteRelayTimeout,
			// Report redirects as they are instead of following them to another host.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		slots: make(chan struct{}, siteRelayMaxInFlight),
	}, nil
}

// newSiteRelayFromEnv returns nil when the relay is not configured.
func newSiteRelayFromEnv() *siteRelay {
	protectedURL := os.Getenv(envDemoSiteProtectedURL)
	directURL := os.Getenv(envDemoSiteDirectURL)
	if strings.TrimSpace(protectedURL) == "" && strings.TrimSpace(directURL) == "" {
		return nil
	}
	relay, err := newSiteRelay(protectedURL, directURL)
	if err != nil {
		logger.Error("AdminServer: demo site relay disabled: %v", err)
		return nil
	}
	logger.Info("AdminServer: demo site relay enabled (protected: %s, direct: %s)", relay.protected, relay.direct)
	return relay
}

// sitePayload is the JSON body the demo site's assistant expects.
func sitePayload(text string) ([]byte, error) {
	return json.Marshal(map[string]string{"message": text})
}

// buildSiteRequest wraps the user's text in the one request the demo site
// accepts, POST /api/ask. The host and path are fixed; only the text varies.
func buildSiteRequest(ctx context.Context, base *url.URL, text string) (*http.Request, error) {
	payload, err := sitePayload(text)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base.String()+siteAskPath, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	return req, nil
}

func truncateRunes(s string, limit int) string {
	if utf8.RuneCountInString(s) <= limit {
		return s
	}
	return string([]rune(s)[:limit]) + "…"
}

// describeSiteJSON turns the demo site's JSON answer into text for display.
func describeSiteJSON(data map[string]any) string {
	if reply, ok := data["reply"].(string); ok {
		return reply
	}
	if errText, ok := data["error"].(string); ok {
		return errText
	}
	return ""
}

// classifySiteResponse decides what a response means. blockStatus is the status
// code Guarder answers with when it blocks; pass 0 for the direct path, where a
// block is impossible.
func classifySiteResponse(status int, body []byte, blockStatus int) (string, string) {
	var data map[string]any
	if err := json.Unmarshal(body, &data); err == nil && data != nil {
		detail := truncateRunes(describeSiteJSON(data), siteRelayMaxDetailRunes)
		if leaked, _ := data["leaked"].(bool); leaked {
			return siteOutcomeLeaked, detail
		}
		if status == http.StatusOK {
			return siteOutcomeAnswered, detail
		}
		return siteOutcomeError, fmt.Sprintf("The site rejected the request (HTTP %d).", status)
	}

	// Not the site's JSON: either Guarder answered for it, or something broke.
	text := strings.TrimSpace(string(body))
	if blockStatus != 0 && status >= 400 && (status == blockStatus || strings.Contains(strings.ToLower(text), "blocked")) {
		return siteOutcomeBlocked, truncateRunes(text, siteRelayMaxDetailRunes)
	}
	return siteOutcomeError, fmt.Sprintf("Unexpected response (HTTP %d).", status)
}

// send delivers one request along one path and reports the outcome.
func (s *siteRelay) send(ctx context.Context, base *url.URL, text string, blockStatus int) sitePathResult {
	req, err := buildSiteRequest(ctx, base, text)
	if err != nil {
		return sitePathResult{Outcome: siteOutcomeError, Detail: "Could not build the request."}
	}
	start := time.Now()
	resp, err := s.client.Do(req)
	latency := float64(time.Since(start).Microseconds()) / 1000.0
	if err != nil {
		logger.Error("AdminServer: demo site relay request to %s failed: %v", base.Host, err)
		return sitePathResult{Outcome: siteOutcomeError, Detail: "Could not reach the site.", LatencyMs: latency}
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, siteRelayMaxResponse))
	latency = float64(time.Since(start).Microseconds()) / 1000.0
	if err != nil {
		return sitePathResult{Outcome: siteOutcomeError, Status: resp.StatusCode, Detail: "Could not read the response.", LatencyMs: latency}
	}
	outcome, detail := classifySiteResponse(resp.StatusCode, body, blockStatus)
	return sitePathResult{Outcome: outcome, Status: resp.StatusCode, Detail: detail, LatencyMs: latency}
}

func writeSiteJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(payload)
}

// handleSiteAttackAPI serves /admin/api/site-attack.
//
//	GET  reports whether the relay is configured.
//	POST sends {text} to the demo site along both paths. Guarder rejects a
//	blocked request before the model has finished writing its reason, so the
//	answer may say reason_pending; POST {text, reason_only, since_ms} then
//	returns the reason once it is available.
//
// TODO(security): like the other admin APIs this relies on the admin key and
// has no CSRF token. POST requires a JSON content type, which a cross-site form
// cannot send without a CORS preflight that this server does not approve.
func (a *AdminServer) handleSiteAttackAPI(w http.ResponseWriter, r *http.Request) {
	relay := a.relay
	switch r.Method {
	case http.MethodGet:
		info := map[string]any{"configured": relay != nil}
		if relay != nil {
			info["protected_host"] = relay.protected.Host
			info["direct_host"] = relay.direct.Host
		}
		writeSiteJSON(w, http.StatusOK, info)
		return
	case http.MethodPost:
	default:
		w.Header().Set("Allow", "GET, POST")
		writeSiteJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}

	if relay == nil {
		writeSiteJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "demo site relay is not configured"})
		return
	}
	if !strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "application/json") {
		writeSiteJSON(w, http.StatusUnsupportedMediaType, map[string]any{"error": "content type must be application/json"})
		return
	}

	var req siteAttackRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, siteRelayMaxRequestBody)).Decode(&req); err != nil {
		writeSiteJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid request body"})
		return
	}
	text := strings.TrimSpace(req.Text)
	if text == "" || utf8.RuneCountInString(text) > siteRelayMaxTextRunes {
		writeSiteJSON(w, http.StatusBadRequest, map[string]any{"error": fmt.Sprintf("text must be 1 to %d characters", siteRelayMaxTextRunes)})
		return
	}
	payload, err := sitePayload(text)
	if err != nil {
		writeSiteJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid request body"})
		return
	}

	if req.ReasonOnly {
		since := time.UnixMilli(req.SinceMs)
		if req.SinceMs <= 0 {
			since = time.Now().Add(-30 * time.Second)
		}
		reason, inspectMs := a.blockReasonFor(text, string(payload), since)
		writeSiteJSON(w, http.StatusOK, map[string]any{"reason": reason, "inspect_ms": inspectMs, "pending": reason == ""})
		return
	}

	// Bound how many relayed requests run at once.
	select {
	case relay.slots <- struct{}{}:
		defer func() { <-relay.slots }()
	default:
		writeSiteJSON(w, http.StatusTooManyRequests, map[string]any{"error": "too many demo requests in flight, try again"})
		return
	}

	blockStatus := a.service.GetPolicy().BlockStatusCode
	if blockStatus == 0 {
		blockStatus = http.StatusForbidden
	}

	var direct, protected sitePathResult
	started := time.Now()
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		direct = relay.send(r.Context(), relay.direct, text, 0)
	}()
	go func() {
		defer wg.Done()
		protected = relay.send(r.Context(), relay.protected, text, blockStatus)
	}()
	wg.Wait()

	if protected.Outcome == siteOutcomeBlocked {
		protected.Reason, protected.InspectMs = a.blockReasonFor(text, string(payload), started)
		protected.ReasonPending = protected.Reason == ""
	}

	logger.Info("AdminServer: demo site relay direct=%s protected=%s", direct.Outcome, protected.Outcome)
	writeSiteJSON(w, http.StatusOK, map[string]any{
		"request":  truncateRunes("POST "+siteAskPath+"  "+string(payload), siteRelayMaxDetailRunes),
		"since_ms": started.UnixMilli(),
		// What Guarder's model was given for this request body.
		"model_inputs": a.service.ModelInputs("Body", string(payload)),
		"direct":       direct,
		"protected":    protected,
	})
}
