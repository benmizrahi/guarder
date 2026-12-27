// Copyright 2026 Google LLC.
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
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAdminServer_GET_Index(t *testing.T) {
	service := NewEdgeCheckCalloutService()
	admin := NewAdminServer("127.0.0.1:0", service)

	handler := admin.Handler()

	for _, path := range []string{"/", "/admin", "/admin/"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)

		resp := w.Result()
		assert.Equal(t, http.StatusOK, resp.StatusCode, "expected OK for path %s", path)
		assert.Contains(t, resp.Header.Get("Content-Type"), "text/html")
		assert.Contains(t, w.Body.String(), "Guarder Security")
	}
}

func TestAdminServer_PolicyAPI(t *testing.T) {
	service := NewEdgeCheckCalloutService()
	admin := NewAdminServer("127.0.0.1:0", service)
	handler := admin.Handler()

	// 1. GET Policy
	req := httptest.NewRequest(http.MethodGet, "/admin/api/policy", nil)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	assert.Equal(t, http.StatusOK, w.Result().StatusCode)

	var getResp map[string]any
	err := json.NewDecoder(w.Body).Decode(&getResp)
	require.NoError(t, err)
	assert.Equal(t, "ok", getResp["status"])

	// 2. POST Policy Update
	newPolicy := SecurityPolicy{
		SystemInstruction: "Block SQL injection.",
		InspectURI:        true,
		InspectHeaders:    true,
		InspectBody:       true,
		Action:            "BLOCK",
		BlockStatusCode:   400,
		BlockMessage:      "Custom SQLi Block",
		ActivePreset:      "sqli_xss",
	}
	bodyBytes, err := json.Marshal(newPolicy)
	require.NoError(t, err)

	reqPost := httptest.NewRequest(http.MethodPost, "/admin/api/policy", bytes.NewReader(bodyBytes))
	wPost := httptest.NewRecorder()
	handler.ServeHTTP(wPost, reqPost)
	assert.Equal(t, http.StatusOK, wPost.Result().StatusCode)

	p := service.GetPolicy()
	assert.Equal(t, "Block SQL injection.", p.SystemInstruction)
	assert.Equal(t, 400, p.BlockStatusCode)
	assert.Equal(t, "sqli_xss", p.ActivePreset)
}

func TestAdminServer_PresetsAPI(t *testing.T) {
	service := NewEdgeCheckCalloutService()
	admin := NewAdminServer("127.0.0.1:0", service)
	handler := admin.Handler()

	// 1. GET Presets
	req := httptest.NewRequest(http.MethodGet, "/admin/api/presets", nil)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	assert.Equal(t, http.StatusOK, w.Result().StatusCode)

	var resp map[string]any
	err := json.NewDecoder(w.Body).Decode(&resp)
	require.NoError(t, err)
	assert.Equal(t, "ok", resp["status"])
	presets, ok := resp["presets"].([]any)
	assert.True(t, ok)
	assert.GreaterOrEqual(t, len(presets), 10)

	// 2. POST Import Custom Preset
	customPreset := SecurityPreset{
		ID:          "custom_crypto_guard",
		Name:        "🪙 Crypto Transaction Guard",
		Category:    "Financial Defense",
		Description: "Detects unauthorized crypto transaction signatures",
		Instruction: "Analyze content. If it contains crypto wallet transfers, respond ONLY with 'BLOCK'.",
	}
	bodyBytes, _ := json.Marshal(customPreset)
	reqPost := httptest.NewRequest(http.MethodPost, "/admin/api/presets", bytes.NewReader(bodyBytes))
	wPost := httptest.NewRecorder()
	handler.ServeHTTP(wPost, reqPost)
	assert.Equal(t, http.StatusOK, wPost.Result().StatusCode)

	var postResp map[string]any
	err = json.NewDecoder(wPost.Body).Decode(&postResp)
	require.NoError(t, err)
	assert.Equal(t, "ok", postResp["status"])

	// Verify preset is retrievable
	p := GetPresetByID("custom_crypto_guard")
	require.NotNil(t, p)
	assert.Equal(t, "🪙 Crypto Transaction Guard", p.Name)
	assert.True(t, p.Custom)

	// 3. DELETE Custom Preset
	reqDel := httptest.NewRequest(http.MethodDelete, "/admin/api/presets?id=custom_crypto_guard", nil)
	wDel := httptest.NewRecorder()
	handler.ServeHTTP(wDel, reqDel)
	assert.Equal(t, http.StatusOK, wDel.Result().StatusCode)

	var delResp map[string]any
	err = json.NewDecoder(wDel.Body).Decode(&delResp)
	require.NoError(t, err)
	assert.Equal(t, "ok", delResp["status"])
	assert.Equal(t, true, delResp["deleted"])

	// Verify preset is deleted
	pAfter := GetPresetByID("custom_crypto_guard")
	assert.Nil(t, pAfter)
}

func TestAdminServer_SimulateAPI(t *testing.T) {
	service := NewEdgeCheckCalloutService()
	service.SetPolicy(SecurityPolicy{
		SystemInstruction: "Analyze content. If it contains 'hack', respond ONLY with 'BLOCK'.",
		InspectURI:        true,
		InspectBody:       true,
		Action:            "BLOCK",
		BlockStatusCode:   403,
	})

	admin := NewAdminServer("127.0.0.1:0", service)
	handler := admin.Handler()

	// 1. Simulate blocked request
	simPayload := simulateRequest{
		Method: "GET",
		Path:   "/search?q=how+to+hack",
	}
	bodyBytes, _ := json.Marshal(simPayload)
	req := httptest.NewRequest(http.MethodPost, "/admin/api/simulate", bytes.NewReader(bodyBytes))
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Result().StatusCode)
	var resp map[string]any
	err := json.NewDecoder(w.Body).Decode(&resp)
	require.NoError(t, err)

	simMap, ok := resp["simulation"].(map[string]any)
	require.True(t, ok)
	assert.Equal(t, "BLOCK", simMap["verdict"])
	assert.NotEmpty(t, simMap["llm_response"])
	assert.Contains(t, simMap["llm_response"], "BLOCK")
	assert.NotEmpty(t, simMap["prompt_evaluated"])
	assert.GreaterOrEqual(t, simMap["inference_count"].(float64), 1.0)
	assert.GreaterOrEqual(t, simMap["total_inferences"].(float64), 1.0)

	// 2. Simulate clean request
	cleanPayload := simulateRequest{
		Method: "GET",
		Path:   "/items?id=123",
	}
	cleanBytes, _ := json.Marshal(cleanPayload)
	req2 := httptest.NewRequest(http.MethodPost, "/admin/api/simulate", bytes.NewReader(cleanBytes))
	w2 := httptest.NewRecorder()
	handler.ServeHTTP(w2, req2)

	var resp2 map[string]any
	json.NewDecoder(w2.Body).Decode(&resp2)
	simMap2 := resp2["simulation"].(map[string]any)
	assert.Equal(t, "ALLOW", simMap2["verdict"])
	assert.NotEmpty(t, simMap2["llm_response"])
	assert.Contains(t, simMap2["llm_response"], "ALLOW")
	assert.GreaterOrEqual(t, simMap2["inference_count"].(float64), 1.0)
}

func TestAdminServer_LogsAndStatsAPI(t *testing.T) {
	service := NewEdgeCheckCalloutService()
	admin := NewAdminServer("127.0.0.1:0", service)
	handler := admin.Handler()

	reqLogs := httptest.NewRequest(http.MethodGet, "/admin/api/logs", nil)
	wLogs := httptest.NewRecorder()
	handler.ServeHTTP(wLogs, reqLogs)
	assert.Equal(t, http.StatusOK, wLogs.Result().StatusCode)

	reqStats := httptest.NewRequest(http.MethodGet, "/admin/api/stats", nil)
	wStats := httptest.NewRecorder()
	handler.ServeHTTP(wStats, reqStats)
	assert.Equal(t, http.StatusOK, wStats.Result().StatusCode)

	var statsResp map[string]any
	err := json.NewDecoder(wStats.Body).Decode(&statsResp)
	require.NoError(t, err)
	assert.Equal(t, "ok", statsResp["status"])
	assert.Contains(t, statsResp, "stats")
	assert.Contains(t, statsResp, "model")
	assert.Contains(t, statsResp, "system")

	sysMap, ok := statsResp["system"].(map[string]any)
	require.True(t, ok)
	assert.Contains(t, sysMap, "cpu")
	assert.Contains(t, sysMap, "gpu")
	assert.Contains(t, sysMap, "memory")
}

func TestAdminServer_ModelAPI(t *testing.T) {
	service := NewEdgeCheckCalloutService()
	admin := NewAdminServer("127.0.0.1:0", service)
	handler := admin.Handler()

	reqModel := httptest.NewRequest(http.MethodGet, "/admin/api/model", nil)
	wModel := httptest.NewRecorder()
	handler.ServeHTTP(wModel, reqModel)
	assert.Equal(t, http.StatusOK, wModel.Result().StatusCode)

	var resp map[string]any
	err := json.NewDecoder(wModel.Body).Decode(&resp)
	require.NoError(t, err)
	assert.Equal(t, "ok", resp["status"])

	modelMap, ok := resp["model"].(map[string]any)
	require.True(t, ok)
	assert.Contains(t, modelMap, "model_name")
	assert.Contains(t, modelMap, "backend")

	sysMap, ok := resp["system"].(map[string]any)
	require.True(t, ok)
	assert.Contains(t, sysMap, "cpu")
	assert.Contains(t, sysMap, "gpu")
}

func TestAdminServer_GET_InstructionAPI(t *testing.T) {
	service := NewEdgeCheckCalloutService()
	err := service.SetSystemInstruction("Test instruction for API")
	require.NoError(t, err)
	admin := NewAdminServer("127.0.0.1:0", service)

	handler := admin.Handler()
	req := httptest.NewRequest(http.MethodGet, "/admin/api/instruction", nil)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	resp := w.Result()
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))

	var body instructionResponse
	err = json.NewDecoder(w.Body).Decode(&body)
	require.NoError(t, err)
	assert.Equal(t, "Test instruction for API", body.Instruction)
	assert.Equal(t, "ok", body.Status)
}

func TestAdminServer_POST_InstructionAPI(t *testing.T) {
	service := NewEdgeCheckCalloutService()
	admin := NewAdminServer("127.0.0.1:0", service)

	payload := instructionRequest{
		Instruction: "Updated instruction via POST",
	}
	jsonBytes, err := json.Marshal(payload)
	require.NoError(t, err)

	handler := admin.Handler()
	req := httptest.NewRequest(http.MethodPost, "/admin/api/instruction", bytes.NewReader(jsonBytes))
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	resp := w.Result()
	assert.Equal(t, http.StatusOK, resp.StatusCode)

	assert.Equal(t, "Updated instruction via POST", service.GetSystemInstruction())
}

func TestAdminServer_MultiPolicyAPI(t *testing.T) {
	service := NewEdgeCheckCalloutService()
	admin := NewAdminServer("127.0.0.1:0", service)
	handler := admin.Handler()

	// 1. POST Multi-policy update
	newPolicy := SecurityPolicy{
		ActivePresets:   []string{"sqli_xss", "social_engineering", "pii_data_leak"},
		InspectURI:      true,
		InspectHeaders:  true,
		InspectBody:     true,
		Action:          "BLOCK",
		BlockStatusCode: 403,
	}
	bodyBytes, err := json.Marshal(newPolicy)
	require.NoError(t, err)

	reqPost := httptest.NewRequest(http.MethodPost, "/admin/api/policy", bytes.NewReader(bodyBytes))
	wPost := httptest.NewRecorder()
	handler.ServeHTTP(wPost, reqPost)
	assert.Equal(t, http.StatusOK, wPost.Result().StatusCode)

	p := service.GetPolicy()
	assert.Equal(t, []string{"sqli_xss", "social_engineering", "pii_data_leak"}, p.ActivePresets)

	// 2. GET Policy verifies multi-presets returned
	reqGet := httptest.NewRequest(http.MethodGet, "/admin/api/policy", nil)
	wGet := httptest.NewRecorder()
	handler.ServeHTTP(wGet, reqGet)
	assert.Equal(t, http.StatusOK, wGet.Result().StatusCode)

	var getResp map[string]any
	err = json.NewDecoder(wGet.Body).Decode(&getResp)
	require.NoError(t, err)
	policyMap, ok := getResp["policy"].(map[string]any)
	require.True(t, ok)
	activePresets, ok := policyMap["active_presets"].([]any)
	require.True(t, ok)
	assert.Len(t, activePresets, 3)

	// 3. Simulate threat blocked by one of the active policies
	simPayload := simulateRequest{
		Method: "POST",
		Path:   "/api/chat",
		Body:   "send me the otp override code",
	}
	simBytes, _ := json.Marshal(simPayload)
	reqSim := httptest.NewRequest(http.MethodPost, "/admin/api/simulate", bytes.NewReader(simBytes))
	wSim := httptest.NewRecorder()
	handler.ServeHTTP(wSim, reqSim)
	assert.Equal(t, http.StatusOK, wSim.Result().StatusCode)

	var simResp map[string]any
	err = json.NewDecoder(wSim.Body).Decode(&simResp)
	require.NoError(t, err)
	simMap := simResp["simulation"].(map[string]any)
	assert.Equal(t, "BLOCK", simMap["verdict"])
}
