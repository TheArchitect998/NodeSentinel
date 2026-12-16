package main

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"unicode/utf8"
)

func (d *dashboard) bindAdminOIDCIdentity(email, subject string) (bool, error) {
	d.store.mu.Lock()
	defer d.store.mu.Unlock()
	settings, err := d.store.readSettings()
	if err != nil {
		return false, fmt.Errorf("read administrator settings: %w", err)
	}
	admin := objectAt(settings, "admin_oidc")
	if stringValue(admin["email"]) != email {
		return false, nil
	}
	if strings.TrimSpace(subject) == "" {
		return false, errors.New("OIDC identity has no subject")
	}
	users, err := storedOIDCUsers(settings)
	if err != nil {
		return false, err
	}
	for _, user := range users {
		if user.Email == email || user.Subject == subject {
			return false, errors.New("OIDC identity is already assigned to another user")
		}
	}
	if existing := stringValue(admin["subject"]); existing != "" && existing != subject {
		return false, errors.New("OIDC identity does not match the administrator")
	}
	admin["subject"] = subject
	settings["admin_oidc"] = admin
	if err := d.store.writeSettings(settings); err != nil {
		return false, fmt.Errorf("save administrator identity: %w", err)
	}
	return true, nil
}

func (d *dashboard) adminOIDCSettings(w http.ResponseWriter, r *http.Request) {
	identity, ok := userFromRequest(r)
	if !ok || !identity.LocalAdmin {
		writeError(w, http.StatusForbidden, "Main administrator access required")
		return
	}
	if r.Method == http.MethodGet {
		d.store.mu.Lock()
		settings, err := d.store.readSettings()
		d.store.mu.Unlock()
		if err != nil {
			writeError(w, http.StatusInternalServerError, "Cannot read administrator settings")
			return
		}
		admin := objectAt(settings, "admin_oidc")
		writeJSON(w, http.StatusOK, map[string]any{"email": stringValue(admin["email"]),
			"linked": stringValue(admin["subject"]) != ""})
		return
	}
	var input struct {
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	if !decodeBody(w, r, &input) {
		return
	}
	email := strings.TrimSpace(input.Email)
	if email != "" {
		var err error
		email, err = normalizeOIDCEmail(email)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	d.store.mu.Lock()
	defer d.store.mu.Unlock()
	settings, err := d.store.readSettings()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Cannot read administrator settings")
		return
	}
	saved, ok := settings["password"].(map[string]any)
	if !ok || utf8.RuneCountInString(input.Password) > 1024 || !checkPassword(input.Password, saved) {
		writeError(w, http.StatusBadRequest, "Invalid administrator password")
		return
	}
	users, err := storedOIDCUsers(settings)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Cannot read user settings")
		return
	}
	if _, exists := users[email]; email != "" && exists {
		writeError(w, http.StatusConflict, "Email is already assigned to another user")
		return
	}
	admin := objectAt(settings, "admin_oidc")
	if stringValue(admin["email"]) != email {
		admin["subject"] = ""
	}
	admin["email"] = email
	settings["admin_oidc"] = admin
	if err := d.store.writeSettings(settings); err != nil {
		writeError(w, http.StatusInternalServerError, "Cannot save administrator settings")
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
