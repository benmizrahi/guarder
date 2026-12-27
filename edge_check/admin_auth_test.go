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
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestAdminServer_Auth_OpenMode(t *testing.T) {
	service := NewEdgeCheckCalloutService()
	admin := NewAdminServer("localhost:8082", service)
	admin.apiKey = "" // Open mode

	handler := admin.Handler()

	req := httptest.NewRequest(http.MethodGet, "/admin/api/policy", nil)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)
}

func TestAdminServer_Auth_ProtectedMode(t *testing.T) {
	service := NewEdgeCheckCalloutService()
	admin := NewAdminServer("localhost:8082", service)
	admin.apiKey = "secret-admin-token-12345"

	handler := admin.Handler()

	// 1. Healthz should always pass without auth
	reqHealth := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	wHealth := httptest.NewRecorder()
	handler.ServeHTTP(wHealth, reqHealth)
	assert.Equal(t, http.StatusOK, wHealth.Code)

	// 2. Unauthenticated API request should return 401 Unauthorized
	reqUnauth := httptest.NewRequest(http.MethodGet, "/admin/api/policy", nil)
	wUnauth := httptest.NewRecorder()
	handler.ServeHTTP(wUnauth, reqUnauth)
	assert.Equal(t, http.StatusUnauthorized, wUnauth.Code)
	assert.Contains(t, wUnauth.Body.String(), "Unauthorized")

	// 3. Authenticated with Authorization Bearer token
	reqBearer := httptest.NewRequest(http.MethodGet, "/admin/api/policy", nil)
	reqBearer.Header.Set("Authorization", "Bearer secret-admin-token-12345")
	wBearer := httptest.NewRecorder()
	handler.ServeHTTP(wBearer, reqBearer)
	assert.Equal(t, http.StatusOK, wBearer.Code)

	// 4. Authenticated with X-Admin-Key header
	reqHeader := httptest.NewRequest(http.MethodGet, "/admin/api/policy", nil)
	reqHeader.Header.Set("X-Admin-Key", "secret-admin-token-12345")
	wHeader := httptest.NewRecorder()
	handler.ServeHTTP(wHeader, reqHeader)
	assert.Equal(t, http.StatusOK, wHeader.Code)

	// 5. Authenticated with Cookie
	reqCookie := httptest.NewRequest(http.MethodGet, "/admin/api/policy", nil)
	reqCookie.AddCookie(&http.Cookie{
		Name:  "guarder_admin_session",
		Value: "secret-admin-token-12345",
	})
	wCookie := httptest.NewRecorder()
	handler.ServeHTTP(wCookie, reqCookie)
	assert.Equal(t, http.StatusOK, wCookie.Code)

	// 6. Login API verification
	loginBody := `{"key":"secret-admin-token-12345"}`
	reqLogin := httptest.NewRequest(http.MethodPost, "/admin/api/auth/login", strings.NewReader(loginBody))
	wLogin := httptest.NewRecorder()
	handler.ServeHTTP(wLogin, reqLogin)
	assert.Equal(t, http.StatusOK, wLogin.Code)
	assert.Contains(t, wLogin.Header().Get("Set-Cookie"), "guarder_admin_session")

	// 7. Invalid Login attempt
	invalidLogin := `{"key":"wrong-password"}`
	reqBadLogin := httptest.NewRequest(http.MethodPost, "/admin/api/auth/login", strings.NewReader(invalidLogin))
	wBadLogin := httptest.NewRecorder()
	handler.ServeHTTP(wBadLogin, reqBadLogin)
	assert.Equal(t, http.StatusUnauthorized, wBadLogin.Code)
}
