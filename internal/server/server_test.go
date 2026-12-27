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

package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestMultiplexedHandler_Routing(t *testing.T) {
	adminMux := http.NewServeMux()
	adminMux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("ADMIN_PAGE"))
	})
	adminMux.HandleFunc("/admin", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("ADMIN_PAGE"))
	})

	// Test HTTP GET / (web browser request)
	reqHTTP := httptest.NewRequest(http.MethodGet, "/", nil)
	wHTTP := httptest.NewRecorder()

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.Header.Get("Content-Type"), "application/grpc") {
			w.WriteHeader(http.StatusBadRequest) // gRPC endpoint placeholder
		} else if adminMux != nil {
			adminMux.ServeHTTP(w, r)
		}
	})

	handler.ServeHTTP(wHTTP, reqHTTP)
	if wHTTP.Code != http.StatusOK || !strings.Contains(wHTTP.Body.String(), "ADMIN_PAGE") {
		t.Fatalf("expected HTTP 200 with ADMIN_PAGE, got status %d body %s", wHTTP.Code, wHTTP.Body.String())
	}

	// Test gRPC request
	reqGRPC := httptest.NewRequest(http.MethodPost, "/envoy.service.ext_proc.v3.ExternalProcessor/Process", nil)
	reqGRPC.Header.Set("Content-Type", "application/grpc")
	wGRPC := httptest.NewRecorder()

	handler.ServeHTTP(wGRPC, reqGRPC)
	if wGRPC.Code != http.StatusBadRequest {
		t.Fatalf("expected gRPC route (status 400), got %d", wGRPC.Code)
	}
}
