package main

import (
	"database/sql"
	"errors"
	"net/http"
	"strings"
)

var buildVersion = "development"

var releaseNotes = map[string]map[string][]string{
	"v2.4.7": {
		"de": {"Lokale Nutzer mit Benutzername und Passwort sowie Passwortwechsel bei der ersten Anmeldung.",
			"Optionale OIDC-Anmeldung für den Hauptadministrator.", "Übersichtlichere Fail2Ban-Benachrichtigungen.",
			"Installation als Web-App in unterstützten Browsern."},
		"en": {"Local users with username and password and a required password change on first sign-in.",
			"Optional OIDC sign-in for the main administrator.", "Clearer Fail2Ban notifications.",
			"Installable as a web app in supported browsers."},
		"fr": {"Utilisateurs locaux avec nom et mot de passe, à modifier lors de la première connexion.",
			"Connexion OIDC facultative pour l’administrateur principal.", "Notifications Fail2Ban plus lisibles.",
			"Installation comme application web dans les navigateurs compatibles."},
	},
}

func releaseIdentity(user authenticatedUser) string {
	if user.LocalAdmin {
		return "local:admin"
	}
	if user.Username != "" {
		return "local:" + user.Username
	}
	return "oidc:" + user.Email
}

func (d *dashboard) getRelease(w http.ResponseWriter, r *http.Request) {
	user, ok := userFromRequest(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "Authentication required")
		return
	}
	notes, hasNotes := releaseNotes[buildVersion]
	show := false
	if hasNotes {
		d.store.mu.Lock()
		settings, err := d.store.readSettings()
		d.store.mu.Unlock()
		if err != nil {
			writeError(w, http.StatusInternalServerError, "Cannot read release settings")
			return
		}
		if stringValue(settings["installed_version"]) != buildVersion {
			var version string
			err := d.store.monitorDB.QueryRow(`SELECT version FROM release_acknowledgements WHERE identity=? AND version=?`,
				releaseIdentity(user), buildVersion).Scan(&version)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				writeError(w, http.StatusInternalServerError, "Cannot read release acknowledgement")
				return
			}
			show = errors.Is(err, sql.ErrNoRows)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"version": buildVersion, "show_notes": show, "notes": notes})
}

func (d *dashboard) acknowledgeRelease(w http.ResponseWriter, r *http.Request) {
	user, ok := userFromRequest(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "Authentication required")
		return
	}
	var input struct {
		Version string `json:"version"`
	}
	if !decodeBody(w, r, &input) {
		return
	}
	if input.Version != buildVersion || strings.TrimSpace(input.Version) == "" || releaseNotes[input.Version] == nil {
		writeError(w, http.StatusBadRequest, "Unknown release version")
		return
	}
	if _, err := d.store.monitorDB.Exec(`INSERT OR IGNORE INTO release_acknowledgements (identity, version) VALUES (?, ?)`,
		releaseIdentity(user), input.Version); err != nil {
		writeError(w, http.StatusInternalServerError, "Cannot save release acknowledgement")
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
