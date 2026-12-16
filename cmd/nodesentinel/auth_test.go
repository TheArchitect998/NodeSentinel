package main

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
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

func TestLocalUserFirstLoginAndRevocation(t *testing.T) {
	d, store := testDashboard(t, map[string]agentConfig{"host-a": {Mode: "push"}})
	hash, err := passwordHash("admin-password")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.writeSettings(map[string]any{"password": hash}); err != nil {
		t.Fatal(err)
	}
	admin := loginForTest(t, d, "admin-password")
	created := request(t, d.handler(), http.MethodPost, "/api/local-users", map[string]any{
		"username": "viewer", "name": "Viewer", "role": "user", "servers": []string{"host-a"},
		"enabled": true, "password": "initial-password",
	}, admin)
	if created.Code != http.StatusCreated {
		t.Fatalf("create local user: %d %s", created.Code, created.Body)
	}
	list := request(t, d.handler(), http.MethodGet, "/api/local-users", nil, admin)
	if bytes.Contains(list.Body.Bytes(), []byte("initial-password")) || bytes.Contains(list.Body.Bytes(), []byte(`"password"`)) {
		t.Fatalf("user list exposes password: %s", list.Body)
	}
	login := request(t, d.handler(), http.MethodPost, "/api/auth/login",
		map[string]string{"username": "viewer", "password": "initial-password"}, nil)
	if login.Code != http.StatusOK {
		t.Fatalf("local login: %d %s", login.Code, login.Body)
	}
	cookie := login.Result().Cookies()[0]
	response := request(t, d.handler(), http.MethodGet, "/api/dashboard", nil, cookie)
	if response.Code != http.StatusForbidden {
		t.Fatalf("dashboard before password change: %d", response.Code)
	}
	response = request(t, d.handler(), http.MethodPost, "/api/auth/password",
		map[string]string{"current_password": "initial-password", "new_password": "initial-password"}, cookie)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("reused initial password: %d", response.Code)
	}
	response = request(t, d.handler(), http.MethodPost, "/api/auth/password",
		map[string]string{"current_password": "initial-password", "new_password": "changed-password"}, cookie)
	if response.Code != http.StatusOK {
		t.Fatalf("change initial password: %d %s", response.Code, response.Body)
	}
	response = request(t, d.handler(), http.MethodPost, "/api/auth/login",
		map[string]string{"username": "viewer", "password": "initial-password"}, nil)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("old password login: %d", response.Code)
	}
	response = request(t, d.handler(), http.MethodPost, "/api/auth/login",
		map[string]string{"username": "viewer", "password": "changed-password"}, nil)
	if response.Code != http.StatusOK {
		t.Fatalf("new password login: %d %s", response.Code, response.Body)
	}
	cookie = response.Result().Cookies()[0]
	response = request(t, d.handler(), http.MethodGet, "/api/dashboard", nil, cookie)
	if response.Code != http.StatusOK || !bytes.Contains(response.Body.Bytes(), []byte(`"host-a"`)) {
		t.Fatalf("dashboard after password change: %d %s", response.Code, response.Body)
	}
	response = request(t, d.handler(), http.MethodDelete, "/api/local-users", map[string]string{"username": "viewer"}, admin)
	if response.Code != http.StatusOK {
		t.Fatalf("delete local user: %d", response.Code)
	}
	response = request(t, d.handler(), http.MethodGet, "/api/dashboard", nil, cookie)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("deleted user session: %d", response.Code)
	}
}

func TestAdminOIDCLinkRejectsExistingUserAndEnforcesSubject(t *testing.T) {
	d, store := testDashboard(t, nil)
	hash, err := passwordHash("admin-password")
	if err != nil {
		t.Fatal(err)
	}
	existing := oidcUser{Email: "viewer@example.test", Role: "user", Enabled: true}
	if err := store.writeSettings(map[string]any{"password": hash, "oidc_users": map[string]oidcUser{existing.Email: existing}}); err != nil {
		t.Fatal(err)
	}
	admin := loginForTest(t, d, "admin-password")
	response := request(t, d.handler(), http.MethodPut, "/api/admin/oidc",
		map[string]string{"email": existing.Email, "password": "admin-password"}, admin)
	if response.Code != http.StatusConflict {
		t.Fatalf("existing user email: %d %s", response.Code, response.Body)
	}
	response = request(t, d.handler(), http.MethodPut, "/api/admin/oidc",
		map[string]string{"email": "admin@example.test", "password": "admin-password"}, admin)
	if response.Code != http.StatusOK {
		t.Fatalf("configure admin email: %d %s", response.Code, response.Body)
	}
	linked, err := d.bindAdminOIDCIdentity("admin@example.test", "subject-one")
	if err != nil || !linked {
		t.Fatalf("link admin identity: %v %v", linked, err)
	}
	if _, err := d.bindAdminOIDCIdentity("admin@example.test", "subject-two"); err == nil {
		t.Fatal("different subject was accepted")
	}
	d.sessions["admin-oidc"] = authSession{User: authenticatedUser{
		Username: "admin", Email: "admin@example.test", Role: "admin", LocalAdmin: true,
		AdminOIDC: true, Revision: "subject-one",
	}, ExpiresAt: time.Now().Add(time.Hour)}
	response = serveAuthRequest(d, http.MethodGet, "/api/dashboard", "", "admin-oidc")
	if response.Code != http.StatusOK {
		t.Fatalf("linked admin session: %d %s", response.Code, response.Body)
	}
	response = request(t, d.handler(), http.MethodPost, "/api/users",
		map[string]any{"email": "admin@example.test", "role": "user", "enabled": true}, admin)
	if response.Code != http.StatusConflict {
		t.Fatalf("duplicate administrator email: %d %s", response.Code, response.Body)
	}
	response = request(t, d.handler(), http.MethodPut, "/api/admin/oidc",
		map[string]string{"email": "new-admin@example.test", "password": "admin-password"}, admin)
	if response.Code != http.StatusOK {
		t.Fatalf("change administrator email: %d %s", response.Code, response.Body)
	}
	response = serveAuthRequest(d, http.MethodGet, "/api/dashboard", "", "admin-oidc")
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("session after unlink: %d", response.Code)
	}
}

func TestMainAdminOIDCLoginWithVerifiedIdentity(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	var provider *httptest.Server
	var nonce string
	provider = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer": provider.URL, "authorization_endpoint": provider.URL + "/authorize",
				"token_endpoint": provider.URL + "/token", "jwks_uri": provider.URL + "/keys",
				"response_types_supported": []string{"code"}, "subject_types_supported": []string{"public"},
				"id_token_signing_alg_values_supported": []string{"RS256"},
			})
		case "/keys":
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{
				"kty": "RSA", "kid": "test-key", "alg": "RS256", "use": "sig",
				"n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
				"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
			}}})
		case "/token":
			encode := func(value any) string {
				data, marshalErr := json.Marshal(value)
				if marshalErr != nil {
					t.Error(marshalErr)
				}
				return base64.RawURLEncoding.EncodeToString(data)
			}
			header := encode(map[string]string{"alg": "RS256", "kid": "test-key"})
			claims := encode(map[string]any{
				"iss": provider.URL, "sub": "admin-subject", "aud": "client-id",
				"iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix(),
				"nonce": nonce, "email": "admin@example.test", "email_verified": true,
			})
			digest := sha256.Sum256([]byte(header + "." + claims))
			signature, signErr := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
			if signErr != nil {
				t.Error(signErr)
				http.Error(w, "signing failed", http.StatusInternalServerError)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{
				"access_token": "access-token", "token_type": "Bearer",
				"id_token": header + "." + claims + "." + base64.RawURLEncoding.EncodeToString(signature),
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer provider.Close()

	d, store := testDashboard(t, nil)
	if err := store.writeSettings(map[string]any{"admin_oidc": map[string]any{"email": "admin@example.test"}}); err != nil {
		t.Fatal(err)
	}
	d.oidcEnabled = true
	d.oidcConfig = dashboardConfig{
		OIDCIssuerURL: provider.URL, OIDCClientID: "client-id", OIDCClientSecret: "client-secret",
		OIDCRedirectURL: "https://monitor.example.test/api/auth/oidc/callback",
	}
	begin := request(t, d.handler(), http.MethodGet, "/api/auth/oidc/login", nil, nil)
	if begin.Code != http.StatusFound {
		t.Fatalf("begin login: %d %s", begin.Code, begin.Body)
	}
	redirect, err := url.Parse(begin.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	nonce = redirect.Query().Get("nonce")
	callback := request(t, d.handler(), http.MethodGet,
		"/api/auth/oidc/callback?state="+url.QueryEscape(redirect.Query().Get("state"))+"&code=example", nil, begin.Result().Cookies()[0])
	if callback.Code != http.StatusSeeOther {
		t.Fatalf("OIDC callback: %d %s", callback.Code, callback.Body)
	}
	var session *http.Cookie
	for _, cookie := range callback.Result().Cookies() {
		if cookie.Name == sessionCookieName {
			session = cookie
		}
	}
	if session == nil {
		t.Fatal("OIDC callback did not create a session")
	}
	status := request(t, d.handler(), http.MethodGet, "/api/auth/status", nil, session)
	if status.Code != http.StatusOK || !bytes.Contains(status.Body.Bytes(), []byte(`"local_admin":true`)) {
		t.Fatalf("admin OIDC status: %d %s", status.Code, status.Body)
	}
}

func TestLocalUserSessionTracksAssignmentsAndPasswordReset(t *testing.T) {
	d, store := testDashboard(t, map[string]agentConfig{"host-a": {Mode: "push"}, "host-b": {Mode: "push"}})
	hash, err := passwordHash("initial-password")
	if err != nil {
		t.Fatal(err)
	}
	local := localUser{Username: "viewer", Role: "user", Enabled: true, Servers: []string{"host-a"},
		Password: hash, Revision: "revision-one"}
	if err := store.writeSettings(map[string]any{"local_users": map[string]localUser{"viewer": local}}); err != nil {
		t.Fatal(err)
	}
	d.sessions["admin"] = authSession{User: authenticatedUser{LocalAdmin: true}, ExpiresAt: time.Now().Add(time.Hour)}
	d.sessions["viewer"] = authSession{User: authenticatedUser{Username: "viewer", Revision: "revision-one"}, ExpiresAt: time.Now().Add(time.Hour)}
	response := serveAuthRequest(d, http.MethodGet, "/api/dashboard", "", "viewer")
	if !bytes.Contains(response.Body.Bytes(), []byte(`"host-a"`)) || bytes.Contains(response.Body.Bytes(), []byte(`"host-b"`)) {
		t.Fatalf("initial assignments: %s", response.Body)
	}
	response = serveAuthRequest(d, http.MethodGet, "/api/local-users", "", "viewer")
	if response.Code != http.StatusForbidden {
		t.Fatalf("regular user management access: %d", response.Code)
	}
	response = serveAuthRequest(d, http.MethodPut, "/api/local-users",
		`{"username":"viewer","role":"user","enabled":true,"servers":["host-b"]}`, "admin")
	if response.Code != http.StatusOK {
		t.Fatalf("change assignments: %d %s", response.Code, response.Body)
	}
	response = serveAuthRequest(d, http.MethodGet, "/api/dashboard", "", "viewer")
	if bytes.Contains(response.Body.Bytes(), []byte(`"host-a"`)) || !bytes.Contains(response.Body.Bytes(), []byte(`"host-b"`)) {
		t.Fatalf("updated assignments: %s", response.Body)
	}
	response = serveAuthRequest(d, http.MethodPut, "/api/local-users",
		`{"username":"viewer","role":"user","enabled":true,"servers":["host-b"],"password":"replacement-password"}`, "admin")
	if response.Code != http.StatusOK {
		t.Fatalf("reset password: %d %s", response.Code, response.Body)
	}
	response = serveAuthRequest(d, http.MethodGet, "/api/dashboard", "", "viewer")
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("old session after password reset: %d", response.Code)
	}
	settings, err := store.readSettings()
	if err != nil {
		t.Fatal(err)
	}
	users, err := storedLocalUsers(settings)
	if err != nil || !users["viewer"].MustChange || users["viewer"].Revision == "revision-one" {
		t.Fatalf("reset account: %#v, %v", users["viewer"], err)
	}
}

func TestReleaseNotesShownOncePerAccountAfterUpgrade(t *testing.T) {
	oldVersion := buildVersion
	buildVersion = "v2.4.7"
	t.Cleanup(func() { buildVersion = oldVersion })
	d, store := testDashboard(t, nil)
	if err := store.writeSettings(map[string]any{"installed_version": "v2.4.6"}); err != nil {
		t.Fatal(err)
	}
	d.sessions["admin"] = authSession{User: authenticatedUser{LocalAdmin: true}, ExpiresAt: time.Now().Add(time.Hour)}
	check := func(want bool) {
		t.Helper()
		response := serveAuthRequest(d, http.MethodGet, "/api/release", "", "admin")
		var payload struct {
			Version   string `json:"version"`
			ShowNotes bool   `json:"show_notes"`
		}
		if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &payload) != nil ||
			payload.Version != "v2.4.7" || payload.ShowNotes != want {
			t.Fatalf("release response: %d %s", response.Code, response.Body)
		}
	}
	check(true)
	response := serveAuthRequest(d, http.MethodPost, "/api/release/acknowledge", `{"version":"v2.4.7"}`, "admin")
	if response.Code != http.StatusOK {
		t.Fatalf("acknowledge release: %d %s", response.Code, response.Body)
	}
	check(false)

	fresh, freshStore := testDashboard(t, nil)
	if err := freshStore.writeSettings(map[string]any{"installed_version": "v2.4.7"}); err != nil {
		t.Fatal(err)
	}
	fresh.sessions["admin"] = authSession{User: authenticatedUser{LocalAdmin: true}, ExpiresAt: time.Now().Add(time.Hour)}
	response = serveAuthRequest(fresh, http.MethodGet, "/api/release", "", "admin")
	if !bytes.Contains(response.Body.Bytes(), []byte(`"show_notes":false`)) {
		t.Fatalf("fresh installation release: %s", response.Body)
	}
}

func TestReleaseBuildMetadata(t *testing.T) {
	expected := os.Getenv("NODESENTINEL_TEST_BUILD_VERSION")
	if expected == "" {
		t.Skip("no expected build version supplied")
	}
	d, _ := testDashboard(t, nil)
	response := request(t, d.handler(), http.MethodGet, "/api/auth/status", nil, nil)
	var status struct {
		Version string `json:"version"`
	}
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &status) != nil || status.Version != expected {
		t.Fatalf("release build status = %d %s, expected version %s", response.Code, response.Body, expected)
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
