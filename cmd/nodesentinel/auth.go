package main

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/mail"
	"net/url"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

const oidcStateCookieName = "nodesentinel_oidc_state"

type authenticatedUser struct {
	Email      string
	Name       string
	Role       string
	Servers    []string
	LocalAdmin bool
	AdminOIDC  bool
	Username   string
	Revision   string
	MustChange bool
}

func (u authenticatedUser) isAdmin() bool {
	return u.LocalAdmin || u.Role == "admin"
}

type authSession struct {
	User      authenticatedUser
	ExpiresAt time.Time
}

type oidcState struct {
	Nonce     string
	Verifier  string
	ExpiresAt time.Time
}

type oidcRuntime struct {
	config   *oauth2.Config
	verifier *oidc.IDTokenVerifier
}

type oidcUser struct {
	Email   string   `json:"email"`
	Name    string   `json:"name"`
	Role    string   `json:"role"`
	Servers []string `json:"servers"`
	Enabled bool     `json:"enabled"`
	Subject string   `json:"subject,omitempty"`
}

type oidcUserInput struct {
	Email   string   `json:"email"`
	Name    string   `json:"name"`
	Role    string   `json:"role"`
	Servers []string `json:"servers"`
	Enabled bool     `json:"enabled"`
}

type authContextKey struct{}

func validateOIDCConfig(cfg dashboardConfig) (bool, error) {
	values := []string{cfg.OIDCIssuerURL, cfg.OIDCClientID, cfg.OIDCClientSecret, cfg.OIDCRedirectURL}
	anySet, allSet := false, true
	for _, value := range values {
		anySet = anySet || value != ""
		allSet = allSet && value != ""
	}
	if !anySet {
		return false, nil
	}
	if !allSet {
		return false, errors.New("OIDC requires issuer URL, client ID, client secret, and redirect URL")
	}
	if err := validateOIDCURL(cfg.OIDCIssuerURL); err != nil {
		return false, fmt.Errorf("invalid OIDC issuer URL: %w", err)
	}
	redirectURL, err := url.Parse(cfg.OIDCRedirectURL)
	if err != nil || redirectURL.Path != "/api/auth/oidc/callback" || redirectURL.RawQuery != "" || redirectURL.Fragment != "" {
		return false, errors.New("OIDC redirect URL must use the /api/auth/oidc/callback path without query or fragment")
	}
	if err := validateOIDCURL(cfg.OIDCRedirectURL); err != nil {
		return false, fmt.Errorf("invalid OIDC redirect URL: %w", err)
	}
	return true, nil
}

func configureOIDC(cfg dashboardConfig) (*oidcRuntime, error) {
	enabled, err := validateOIDCConfig(cfg)
	if err != nil {
		return nil, err
	}
	if !enabled {
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	provider, err := oidc.NewProvider(ctx, cfg.OIDCIssuerURL)
	if err != nil {
		return nil, fmt.Errorf("discover OIDC provider: %w", err)
	}
	return &oidcRuntime{
		config: &oauth2.Config{
			ClientID: cfg.OIDCClientID, ClientSecret: cfg.OIDCClientSecret,
			Endpoint: provider.Endpoint(), RedirectURL: cfg.OIDCRedirectURL,
			Scopes: []string{oidc.ScopeOpenID, "email", "profile"},
		},
		verifier: provider.Verifier(&oidc.Config{ClientID: cfg.OIDCClientID}),
	}, nil
}

func validateOIDCURL(raw string) error {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" ||
		parsed.Fragment != "" || parsed.Opaque != "" {
		return errors.New("must be an absolute URL without credentials, query, or fragment")
	}
	if parsed.Scheme == "https" {
		return nil
	}
	host := strings.ToLower(parsed.Hostname())
	if parsed.Scheme == "http" && (host == "localhost" || host == "127.0.0.1" || host == "::1") {
		return nil
	}
	return errors.New("HTTPS is required except for localhost development")
}

func (d *dashboard) beginOIDCLogin(w http.ResponseWriter, r *http.Request) {
	if !d.oidcEnabled {
		http.NotFound(w, r)
		return
	}
	d.oidcInitMu.Lock()
	if d.oidc == nil {
		runtime, err := configureOIDC(d.oidcConfig)
		if err != nil {
			d.oidcInitMu.Unlock()
			http.Error(w, "OIDC provider discovery failed", http.StatusServiceUnavailable)
			return
		}
		d.oidc = runtime
	}
	oidc := d.oidc
	d.oidcInitMu.Unlock()
	state, err := randomToken(32)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Cannot start OIDC login")
		return
	}
	nonce, err := randomToken(32)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Cannot start OIDC login")
		return
	}
	verifier := oauth2.GenerateVerifier()
	expires := time.Now().Add(5 * time.Minute)
	d.mu.Lock()
	for key, saved := range d.oidcStates {
		if !saved.ExpiresAt.After(time.Now()) {
			delete(d.oidcStates, key)
		}
	}
	d.oidcStates[state] = oidcState{Nonce: nonce, Verifier: verifier, ExpiresAt: expires}
	d.mu.Unlock()
	http.SetCookie(w, &http.Cookie{
		Name: oidcStateCookieName, Value: state, Path: "/api/auth/oidc/callback",
		MaxAge: 300, HttpOnly: true, Secure: secureCookie(r), SameSite: http.SameSiteLaxMode,
	})
	http.Redirect(w, r, oidc.config.AuthCodeURL(state,
		oauth2.SetAuthURLParam("nonce", nonce), oauth2.S256ChallengeOption(verifier)), http.StatusFound)
}

func (d *dashboard) completeOIDCLogin(w http.ResponseWriter, r *http.Request) {
	cookie, cookieErr := r.Cookie(oidcStateCookieName)
	state := r.URL.Query().Get("state")
	d.mu.Lock()
	saved, exists := d.oidcStates[state]
	delete(d.oidcStates, state)
	d.mu.Unlock()
	http.SetCookie(w, &http.Cookie{
		Name: oidcStateCookieName, Value: "", Path: "/api/auth/oidc/callback",
		MaxAge: -1, HttpOnly: true, Secure: secureCookie(r), SameSite: http.SameSiteLaxMode,
	})
	d.oidcInitMu.Lock()
	oidc := d.oidc
	d.oidcInitMu.Unlock()
	if oidc == nil || cookieErr != nil || subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(state)) != 1 ||
		!exists || !saved.ExpiresAt.After(time.Now()) {
		http.Error(w, "OIDC login state is invalid or expired", http.StatusBadRequest)
		return
	}
	if r.URL.Query().Get("error") != "" || r.URL.Query().Get("code") == "" {
		http.Error(w, "OIDC provider did not complete login", http.StatusUnauthorized)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	token, err := oidc.config.Exchange(ctx, r.URL.Query().Get("code"), oauth2.VerifierOption(saved.Verifier))
	if err != nil {
		http.Error(w, "OIDC token exchange failed", http.StatusUnauthorized)
		return
	}
	rawIDToken, ok := token.Extra("id_token").(string)
	if !ok || rawIDToken == "" {
		http.Error(w, "OIDC provider did not return an ID token", http.StatusUnauthorized)
		return
	}
	idToken, err := oidc.verifier.Verify(ctx, rawIDToken)
	if err != nil {
		http.Error(w, "OIDC ID token is invalid", http.StatusUnauthorized)
		return
	}
	if idToken.Nonce != saved.Nonce {
		http.Error(w, "OIDC nonce does not match", http.StatusUnauthorized)
		return
	}
	var claims struct {
		Email         string `json:"email"`
		EmailVerified bool   `json:"email_verified"`
		Name          string `json:"name"`
	}
	if err := idToken.Claims(&claims); err != nil || !claims.EmailVerified {
		http.Error(w, "OIDC identity must provide a verified email address", http.StatusUnauthorized)
		return
	}
	email, err := normalizeOIDCEmail(claims.Email)
	if err != nil {
		http.Error(w, "OIDC identity email is invalid", http.StatusUnauthorized)
		return
	}
	admin, err := d.bindAdminOIDCIdentity(email, idToken.Subject)
	if err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	if admin {
		if err := d.createSession(w, r, authenticatedUser{
			Username: "admin", Email: email, Name: "Administrator", Role: "admin", LocalAdmin: true,
			AdminOIDC: true, Revision: idToken.Subject,
		}); err != nil {
			writeError(w, http.StatusInternalServerError, "Cannot create session")
			return
		}
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	user, err := d.bindOIDCIdentity(email, idToken.Subject, claims.Name)
	if err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	if err := d.createSession(w, r, authenticatedUser{
		Email: user.Email, Name: user.Name, Role: user.Role, Servers: user.Servers,
	}); err != nil {
		writeError(w, http.StatusInternalServerError, "Cannot create session")
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (d *dashboard) bindOIDCIdentity(email, subject, name string) (oidcUser, error) {
	if strings.TrimSpace(subject) == "" {
		return oidcUser{}, errors.New("OIDC identity has no subject")
	}
	d.store.mu.Lock()
	defer d.store.mu.Unlock()
	settings, err := d.store.readSettings()
	if err != nil {
		return oidcUser{}, fmt.Errorf("read user settings: %w", err)
	}
	users, err := storedOIDCUsers(settings)
	if err != nil {
		return oidcUser{}, err
	}
	admin := objectAt(settings, "admin_oidc")
	if stringValue(admin["email"]) == email || stringValue(admin["subject"]) == subject {
		return oidcUser{}, errors.New("OIDC identity is assigned to the main administrator")
	}
	user, exists := users[email]
	if !exists || !user.Enabled {
		return oidcUser{}, errors.New("No active NodeSentinel user is provisioned for this OIDC identity")
	}
	for key, existing := range users {
		if key != email && existing.Subject == subject {
			return oidcUser{}, errors.New("OIDC identity is already linked to another user")
		}
	}
	if user.Subject != "" && user.Subject != subject {
		return oidcUser{}, errors.New("OIDC identity does not match the provisioned user")
	}
	user.Subject = subject
	if user.Name == "" {
		user.Name = singleLine(name)
	}
	users[email] = user
	settings["oidc_users"] = users
	if err := d.store.writeSettings(settings); err != nil {
		return oidcUser{}, fmt.Errorf("save OIDC identity: %w", err)
	}
	return user, nil
}

func secureCookie(r *http.Request) bool {
	return r.TLS != nil || trustedProxy(r.RemoteAddr) && r.Header.Get("X-Forwarded-Proto") == "https"
}

func (d *dashboard) createSession(w http.ResponseWriter, r *http.Request, user authenticatedUser) error {
	token, err := randomToken(32)
	if err != nil {
		return err
	}
	now := time.Now()
	d.mu.Lock()
	for existing, session := range d.sessions {
		if !session.ExpiresAt.After(now) {
			delete(d.sessions, existing)
		}
	}
	d.sessions[token] = authSession{User: user, ExpiresAt: now.Add(sessionDuration)}
	d.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: sessionCookieName, Value: token, Path: "/", MaxAge: int(sessionDuration.Seconds()),
		HttpOnly: true, Secure: secureCookie(r), SameSite: http.SameSiteStrictMode})
	return nil
}

func (d *dashboard) sessionForRequest(r *http.Request) (authenticatedUser, bool, error) {
	cookie, err := r.Cookie(sessionCookieName)
	if err != nil {
		return authenticatedUser{}, false, nil
	}
	d.mu.Lock()
	session, exists := d.sessions[cookie.Value]
	if !exists || !session.ExpiresAt.After(time.Now()) {
		delete(d.sessions, cookie.Value)
		d.mu.Unlock()
		return authenticatedUser{}, false, nil
	}
	d.mu.Unlock()
	if session.User.AdminOIDC {
		d.store.mu.Lock()
		settings, err := d.store.readSettings()
		d.store.mu.Unlock()
		if err != nil {
			return authenticatedUser{}, false, err
		}
		admin := objectAt(settings, "admin_oidc")
		if stringValue(admin["email"]) != session.User.Email ||
			stringValue(admin["subject"]) == "" || stringValue(admin["subject"]) != session.User.Revision {
			d.deleteSession(cookie.Value)
			return authenticatedUser{}, false, nil
		}
		return session.User, true, nil
	}
	if session.User.Username != "" && !session.User.LocalAdmin {
		d.store.mu.Lock()
		settings, err := d.store.readSettings()
		d.store.mu.Unlock()
		if err != nil {
			return authenticatedUser{}, false, err
		}
		users, err := storedLocalUsers(settings)
		if err != nil {
			return authenticatedUser{}, false, err
		}
		user, exists := users[session.User.Username]
		if !exists || !user.Enabled || user.Revision == "" || user.Revision != session.User.Revision {
			d.deleteSession(cookie.Value)
			return authenticatedUser{}, false, nil
		}
		return authenticatedUser{Username: user.Username, Name: user.Name, Role: user.Role,
			Servers: user.Servers, Revision: user.Revision, MustChange: user.MustChange}, true, nil
	}
	if session.User.LocalAdmin {
		return session.User, true, nil
	}
	d.store.mu.Lock()
	settings, err := d.store.readSettings()
	d.store.mu.Unlock()
	if err != nil {
		return authenticatedUser{}, false, err
	}
	users, err := storedOIDCUsers(settings)
	if err != nil {
		return authenticatedUser{}, false, err
	}
	user, exists := users[session.User.Email]
	if !exists || !user.Enabled || user.Subject == "" {
		d.deleteSession(cookie.Value)
		return authenticatedUser{}, false, nil
	}
	current := authenticatedUser{Email: user.Email, Name: user.Name, Role: user.Role, Servers: user.Servers}
	d.mu.Lock()
	if currentSession, ok := d.sessions[cookie.Value]; ok {
		currentSession.User = current
		d.sessions[cookie.Value] = currentSession
	}
	d.mu.Unlock()
	return current, true, nil
}

func (d *dashboard) deleteSession(token string) {
	d.mu.Lock()
	delete(d.sessions, token)
	d.mu.Unlock()
}

func userFromRequest(r *http.Request) (authenticatedUser, bool) {
	user, ok := r.Context().Value(authContextKey{}).(authenticatedUser)
	return user, ok
}

func allowedUserAPI(method, path string) bool {
	if method == http.MethodPost && (path == "/api/auth/logout" || path == "/api/auth/password" ||
		path == "/api/release/acknowledge") {
		return true
	}
	if method != http.MethodGet && method != http.MethodHead {
		return false
	}
	return path == "/api/release" || path == "/api/dashboard" || path == "/api/events" ||
		path == "/api/history" || path == "/api/history/containers" || path == "/api/history/services"
}

func (d *dashboard) userCanAccessServer(r *http.Request, name string) bool {
	if _, exists := d.agents[name]; !exists {
		return false
	}
	user, ok := userFromRequest(r)
	return ok && (user.isAdmin() || slices.Contains(user.Servers, name))
}

func normalizeOIDCEmail(value string) (string, error) {
	email := strings.ToLower(strings.TrimSpace(value))
	address, err := mail.ParseAddress(email)
	if err != nil || address.Address != email || len(email) > 254 {
		return "", errors.New("invalid email address")
	}
	return email, nil
}

func storedOIDCUsers(settings map[string]any) (map[string]oidcUser, error) {
	users := map[string]oidcUser{}
	raw, exists := settings["oidc_users"]
	if !exists {
		return users, nil
	}
	data, err := json.Marshal(raw)
	if err != nil {
		return nil, fmt.Errorf("encode OIDC users: %w", err)
	}
	if err := json.Unmarshal(data, &users); err != nil || users == nil {
		return nil, errors.New("stored OIDC user list is invalid")
	}
	return users, nil
}

func (d *dashboard) getUsers(w http.ResponseWriter, _ *http.Request) {
	d.store.mu.Lock()
	settings, err := d.store.readSettings()
	d.store.mu.Unlock()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Cannot read user settings")
		return
	}
	users, err := storedOIDCUsers(settings)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Cannot read user settings")
		return
	}
	result := make([]oidcUserInput, 0, len(users))
	for _, user := range users {
		user.Servers = append([]string(nil), user.Servers...)
		sort.Strings(user.Servers)
		result = append(result, oidcUserInput{
			Email: user.Email, Name: user.Name, Role: user.Role, Servers: user.Servers, Enabled: user.Enabled,
		})
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Email < result[j].Email })
	writeJSON(w, http.StatusOK, map[string]any{"users": result})
}

func (d *dashboard) createUser(w http.ResponseWriter, r *http.Request) {
	var input oidcUserInput
	if !decodeBody(w, r, &input) {
		return
	}
	user, err := d.validateOIDCUser(input)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	d.store.mu.Lock()
	defer d.store.mu.Unlock()
	settings, err := d.store.readSettings()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Cannot read user settings")
		return
	}
	users, err := storedOIDCUsers(settings)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Cannot read user settings")
		return
	}
	if _, exists := users[user.Email]; exists {
		writeError(w, http.StatusConflict, "A user with this email already exists")
		return
	}
	if stringValue(objectAt(settings, "admin_oidc")["email"]) == user.Email {
		writeError(w, http.StatusConflict, "Email is already assigned to the main administrator")
		return
	}
	users[user.Email] = user
	settings["oidc_users"] = users
	if err := d.store.writeSettings(settings); err != nil {
		writeError(w, http.StatusInternalServerError, "Cannot save user settings")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]bool{"ok": true})
}

func (d *dashboard) updateUser(w http.ResponseWriter, r *http.Request) {
	var input oidcUserInput
	if !decodeBody(w, r, &input) {
		return
	}
	user, err := d.validateOIDCUser(input)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	d.store.mu.Lock()
	defer d.store.mu.Unlock()
	settings, err := d.store.readSettings()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Cannot read user settings")
		return
	}
	users, err := storedOIDCUsers(settings)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Cannot read user settings")
		return
	}
	old, exists := users[user.Email]
	if !exists {
		writeError(w, http.StatusNotFound, "User not found")
		return
	}
	user.Subject = old.Subject
	users[user.Email] = user
	settings["oidc_users"] = users
	if err := d.store.writeSettings(settings); err != nil {
		writeError(w, http.StatusInternalServerError, "Cannot save user settings")
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (d *dashboard) deleteUser(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Email string `json:"email"`
	}
	if !decodeBody(w, r, &input) {
		return
	}
	email, err := normalizeOIDCEmail(input.Email)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	d.store.mu.Lock()
	defer d.store.mu.Unlock()
	settings, err := d.store.readSettings()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Cannot read user settings")
		return
	}
	users, err := storedOIDCUsers(settings)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Cannot read user settings")
		return
	}
	if _, exists := users[email]; !exists {
		writeError(w, http.StatusNotFound, "User not found")
		return
	}
	delete(users, email)
	settings["oidc_users"] = users
	if err := d.store.writeSettings(settings); err != nil {
		writeError(w, http.StatusInternalServerError, "Cannot save user settings")
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (d *dashboard) validateOIDCUser(input oidcUserInput) (oidcUser, error) {
	email, err := normalizeOIDCEmail(input.Email)
	if err != nil {
		return oidcUser{}, err
	}
	role := input.Role
	if role != "admin" && role != "user" {
		return oidcUser{}, errors.New("role must be admin or user")
	}
	if len(input.Name) > 128 || strings.ContainsAny(input.Name, "\r\n\x00") {
		return oidcUser{}, errors.New("display name must be at most 128 characters and a single line")
	}
	servers := make([]string, 0, len(input.Servers))
	seen := map[string]bool{}
	for _, name := range input.Servers {
		if _, exists := d.agents[name]; !exists || seen[name] {
			return oidcUser{}, errors.New("server assignment is invalid")
		}
		seen[name] = true
		servers = append(servers, name)
	}
	if role == "admin" {
		servers = nil
	}
	sort.Strings(servers)
	return oidcUser{Email: email, Name: strings.TrimSpace(input.Name), Role: role,
		Servers: servers, Enabled: input.Enabled}, nil
}
