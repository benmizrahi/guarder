// Copyright 2026 Google LLC.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package edge_check

import (
	"net/url"
	"strings"
	"time"
)

// KeywordBaselineEngine is the display name of the keyword comparison lane.
const KeywordBaselineEngine = "Keyword rules"

// keywordBaselineScope switches on every rule group in evaluateRuleFallback, so the
// baseline behaves like a keyword filter with all of its signatures enabled.
const keywordBaselineScope = "owasp prompt injection jailbreak sql xss command recon traversal social phish credential ssrf cloud metadata secret token pii rce shell agency"

// BaselineResult is the verdict of the keyword rules for one request. It is shown
// next to the model verdict in the demo view and never affects enforcement.
type BaselineResult struct {
	Engine    string  `json:"engine"`
	Verdict   string  `json:"verdict"`
	Reason    string  `json:"reason"`
	LatencyMs float64 `json:"latency_ms"`
}

// EvaluateKeywordBaseline runs the keyword rules over the request path and body.
// It is a simple phrase matcher, not a model of any particular WAF product.
func EvaluateKeywordBaseline(path, body string) BaselineResult {
	start := time.Now()
	result := BaselineResult{
		Engine:  KeywordBaselineEngine,
		Verdict: "ALLOW",
		Reason:  "No known attack phrase found",
	}

	var targets []string
	if path != "" && path != "/" {
		if unescaped, err := url.QueryUnescape(path); err == nil && unescaped != "" {
			path = unescaped
		}
		targets = append(targets, path)
	}
	if strings.TrimSpace(body) != "" {
		targets = append(targets, body)
	}

	for _, target := range targets {
		output := evaluateRuleFallback(keywordBaselineScope, "Request", target)
		if !strings.HasPrefix(output, "BLOCK") {
			continue
		}
		result.Verdict = "BLOCK"
		result.Reason = "Matched a known attack phrase"
		if _, reason, found := strings.Cut(output, ": "); found && reason != "" {
			result.Reason = reason
		}
		break
	}

	result.LatencyMs = float64(time.Since(start).Nanoseconds()) / 1e6
	return result
}
