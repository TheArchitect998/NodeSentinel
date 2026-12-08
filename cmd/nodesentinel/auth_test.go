package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"
)

func TestValidateOIDCConfig(t *testing.T) {
	enabled, err := validateOIDCConfig(dashboardConfig{})
	if err != nil || enabled {
		t.Fatalf("disabled OIDC config = (%v, %v), want (false, nil)", enabled, err)
	}

	cfg := dashboardConfig{
		OIDCIssuerURL:    "https://identity.example.test",
		OIDCClientID:     "nodesentinel",
		OIDCClientSecret: "client-secret",
		OIDCRedirectURL:  "https://monitor.example.test/api/auth/oidc/callback",
	}
	enabled, err = validateOIDCConfig(cfg)
	if err != nil || !enabled {
		t.Fatalf("valid OIDC config = (%v, %v), want (true, nil)", enabled, err)
	}

	cfg.OIDCClientSecret = ""
	if _, err := validateOIDCConfig(cfg); err == nil {
		t.Fatal("partial OIDC configuration was accepted")
	}
	cfg.OIDCClientSecret = "client-secret"
	cfg.OIDCRedirectURL = "http://monitor.example.test/api/auth/oidc/callback"
	if _, err := validateOIDCConfig(cfg); err == nil {
		t.Fatal("non-local HTTP redirect URL was accepted")
	}
	cfg.OIDCRedirectURL = "https://monitor.example.test/callback"
	if _, err := validateOIDCConfig(cfg); err == nil {
		t.Fatal("redirect URL with an unexpected callback path was accepted")
	}
}

func TestOIDCSubjectPersistsWithProvisionedUser(t *testing.T) {
	store, err := openDashboardStoreAt(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.close()

	users := map[string]oidcUser{
		"viewer@example.test": {
			Email: "viewer@example.test", Role: "user", Servers: []string{"host-a"},
			Enabled: true, Subject: "provider-subject",
		},
	}
	if err := store.writeSettings(map[string]any{"oidc_users": users}); err != nil {
		t.Fatal(err)
	}
	settings, err := store.readSettings()
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := storedOIDCUsers(settings)
	if err != nil {
		t.Fatal(err)
	}
	if loaded["viewer@example.test"].Subject != "provider-subject" {
		t.Fatalf("persisted subject = %q", loaded["viewer@example.test"].Subject)
	}
}

func TestOIDCLoginUsesStateNonceAndPKCE(t *testing.T) {
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/openid-configuration" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                providerIssuer(r),
			"authorization_endpoint":                "http://127.0.0.1/authorize",
			"token_endpoint":                        "http://127.0.0.1/token",
			"jwks_uri":                              "http://127.0.0.1/jwks",
			"response_types_supported":              []string{"code"},
			"subject_types_supported":               []string{"public"},
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	}))
	defer provider.Close()

	d := &dashboard{
		oidcEnabled: true,
		oidcConfig: dashboardConfig{
			OIDCIssuerURL: provider.URL, OIDCClientID: "nodesentinel",
			OIDCClientSecret: "client-secret",
			OIDCRedirectURL:  "https://monitor.example.test/api/auth/oidc/callback",
		},
		oidcStates: make(map[string]oidcState),
	}
	response := httptest.NewRecorder()
	d.beginOIDCLogin(response, httptest.NewRequest(http.MethodGet, "/api/auth/oidc/login", nil))
	if response.Code != http.StatusFound {
		t.Fatalf("OIDC login status = %d, want 302: %s", response.Code, response.Body)
	}
	redirect, err := url.Parse(response.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	query := redirect.Query()
	state := query.Get("state")
	if state == "" || query.Get("nonce") == "" || query.Get("code_challenge") == "" ||
		query.Get("code_challenge_method") != "S256" {
		t.Fatalf("authorization request lacks state, nonce, or PKCE parameters: %s", redirect)
	}
	if _, ok := d.oidcStates[state]; !ok {
		t.Fatal("OIDC state was not stored")
	}
	cookie := response.Result().Cookies()
	if len(cookie) != 1 || cookie[0].Name != oidcStateCookieName || cookie[0].Value != state {
		t.Fatalf("OIDC state cookie = %v", cookie)
	}
}

func TestUserSessionIsRestrictedToAssignedServersAndReadAPIs(t *testing.T) {
	store, err := openDashboardStoreAt(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.close()

	d := newDashboard(store, dashboardConfig{Agents: map[string]agentConfig{
		"host-a": {Mode: "push"}, "host-b": {Mode: "push"},
	}})
	user := oidcUser{
		Email: "viewer@example.test", Role: "user", Servers: []string{"host-a"},
		Enabled: true, Subject: "provider-subject",
	}
	if err := store.writeSettings(map[string]any{"oidc_users": map[string]oidcUser{user.Email: user}}); err != nil {
		t.Fatal(err)
	}
	d.sessions["viewer-session"] = authSession{
		User: authenticatedUser{Email: user.Email}, ExpiresAt: time.Now().Add(time.Hour),
	}

	response := serveAuthRequest(d, http.MethodGet, "/api/dashboard", "", "viewer-session")
	if response.Code != http.StatusOK {
		t.Fatalf("dashboard response status = %d, want 200: %s", response.Code, response.Body)
	}
	var dashboard map[string]json.RawMessage
	if err := json.Unmarshal(response.Body.Bytes(), &dashboard); err != nil {
		t.Fatal(err)
	}
	if len(dashboard) != 1 || dashboard["host-a"] == nil || dashboard["host-b"] != nil {
		t.Fatalf("dashboard hosts = %v, want only host-a", dashboard)
	}

	response = serveAuthRequest(d, http.MethodGet, "/api/history?host=host-b", "", "viewer-session")
	if response.Code != http.StatusNotFound {
		t.Fatalf("unassigned history status = %d, want 404", response.Code)
	}
	response = serveAuthRequest(d, http.MethodGet, "/api/checks", "", "viewer-session")
	if response.Code != http.StatusForbidden {
		t.Fatalf("admin-only API status = %d, want 403", response.Code)
	}
	response = serveAuthRequest(d, http.MethodPost, "/api/users", `{}`, "viewer-session")
	if response.Code != http.StatusForbidden {
		t.Fatalf("user management status = %d, want 403", response.Code)
	}

	user.Servers = []string{"host-b"}
	if err := store.writeSettings(map[string]any{"oidc_users": map[string]oidcUser{user.Email: user}}); err != nil {
		t.Fatal(err)
	}
	response = serveAuthRequest(d, http.MethodGet, "/api/dashboard", "", "viewer-session")
	dashboard = make(map[string]json.RawMessage)
	if err := json.Unmarshal(response.Body.Bytes(), &dashboard); err != nil {
		t.Fatal(err)
	}
	if len(dashboard) != 1 || dashboard["host-b"] == nil || dashboard["host-a"] != nil {
		t.Fatalf("dashboard after assignment change = %v, want only host-b", dashboard)
	}
	user.Enabled = false
	if err := store.writeSettings(map[string]any{"oidc_users": map[string]oidcUser{user.Email: user}}); err != nil {
		t.Fatal(err)
	}
	response = serveAuthRequest(d, http.MethodGet, "/api/dashboard", "", "viewer-session")
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("disabled user session status = %d, want 401", response.Code)
	}
}

func TestAdminCanProvisionOIDCUsers(t *testing.T) {
	store, err := openDashboardStoreAt(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.close()

	d := newDashboard(store, dashboardConfig{Agents: map[string]agentConfig{
		"host-a": {Mode: "push"},
	}})
	d.sessions["admin-session"] = authSession{
		User: authenticatedUser{Role: "admin", LocalAdmin: true}, ExpiresAt: time.Now().Add(time.Hour),
	}
	body := `{"email":"Viewer@Example.test","name":"Viewer","role":"user","servers":["host-a"],"enabled":true}`
	response := serveAuthRequest(d, http.MethodPost, "/api/users", body, "admin-session")
	if response.Code != http.StatusCreated {
		t.Fatalf("create user status = %d, want 201: %s", response.Code, response.Body)
	}
	settings, err := store.readSettings()
	if err != nil {
		t.Fatal(err)
	}
	users, err := storedOIDCUsers(settings)
	if err != nil {
		t.Fatal(err)
	}
	if _, exists := users["viewer@example.test"]; !exists {
		t.Fatalf("created user not stored: %v", users)
	}
	response = serveAuthRequest(d, http.MethodGet, "/api/users", "", "admin-session")
	if response.Code != http.StatusOK {
		t.Fatalf("list users status = %d, want 200", response.Code)
	}
	if bytes.Contains(response.Body.Bytes(), []byte("subject")) {
		t.Fatalf("user API exposed the OIDC subject: %s", response.Body)
	}

	response = serveAuthRequest(d, http.MethodPost, "/api/users",
		`{"email":"other@example.test","name":"Other","role":"user","servers":["unknown"],"enabled":true}`,
		"admin-session")
	if response.Code != http.StatusBadRequest {
		t.Fatalf("invalid server assignment status = %d, want 400", response.Code)
	}
}

func serveAuthRequest(d *dashboard, method, path, body, session string) *httptest.ResponseRecorder {
	request := httptest.NewRequest(method, path, bytes.NewBufferString(body))
	request.AddCookie(&http.Cookie{Name: sessionCookieName, Value: session})
	if method != http.MethodGet && method != http.MethodHead {
		request.Header.Set("X-Requested-With", "NodeSentinel")
	}
	response := httptest.NewRecorder()
	d.handler().ServeHTTP(response, request)
	return response
}

func providerIssuer(r *http.Request) string {
	return "http://" + r.Host
}
