package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"sort"
	"strings"
)

var localUsernamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{2,63}$`)

type localUser struct {
	Username   string         `json:"username"`
	Name       string         `json:"name"`
	Role       string         `json:"role"`
	Servers    []string       `json:"servers"`
	Enabled    bool           `json:"enabled"`
	Password   map[string]any `json:"password"`
	MustChange bool           `json:"must_change"`
	Revision   string         `json:"revision"`
}

type localUserInput struct {
	Username string   `json:"username"`
	Name     string   `json:"name"`
	Role     string   `json:"role"`
	Servers  []string `json:"servers"`
	Enabled  bool     `json:"enabled"`
	Password string   `json:"password,omitempty"`
}

func storedLocalUsers(settings map[string]any) (map[string]localUser, error) {
	users := make(map[string]localUser)
	raw, exists := settings["local_users"]
	if !exists {
		return users, nil
	}
	data, err := json.Marshal(raw)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(data, &users); err != nil || users == nil {
		return nil, errors.New("stored local user list is invalid")
	}
	return users, nil
}

func (d *dashboard) validateLocalUser(input localUserInput) (localUser, error) {
	username := strings.ToLower(strings.TrimSpace(input.Username))
	if !localUsernamePattern.MatchString(username) || username == "admin" {
		return localUser{}, errors.New("username must be 3 to 64 letters, digits, dots, underscores or hyphens and cannot be admin")
	}
	if input.Role != "admin" && input.Role != "user" {
		return localUser{}, errors.New("role must be admin or user")
	}
	if len(input.Name) > 128 || strings.ContainsAny(input.Name, "\r\n\x00") {
		return localUser{}, errors.New("display name must be at most 128 characters and a single line")
	}
	servers := make([]string, 0, len(input.Servers))
	for _, name := range input.Servers {
		if _, exists := d.agents[name]; !exists || slices.Contains(servers, name) {
			return localUser{}, errors.New("server assignment is invalid")
		}
		servers = append(servers, name)
	}
	if input.Role == "admin" {
		servers = nil
	}
	sort.Strings(servers)
	return localUser{Username: username, Name: strings.TrimSpace(input.Name), Role: input.Role,
		Servers: servers, Enabled: input.Enabled}, nil
}

func (d *dashboard) getLocalUsers(w http.ResponseWriter, _ *http.Request) {
	d.store.mu.Lock()
	settings, err := d.store.readSettings()
	d.store.mu.Unlock()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Cannot read user settings")
		return
	}
	users, err := storedLocalUsers(settings)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Cannot read user settings")
		return
	}
	result := make([]localUserInput, 0, len(users))
	for _, user := range users {
		result = append(result, localUserInput{Username: user.Username, Name: user.Name, Role: user.Role,
			Servers: user.Servers, Enabled: user.Enabled})
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Username < result[j].Username })
	writeJSON(w, http.StatusOK, map[string]any{"users": result})
}

func (d *dashboard) saveLocalUser(w http.ResponseWriter, r *http.Request) {
	var input localUserInput
	if !decodeBody(w, r, &input) {
		return
	}
	user, err := d.validateLocalUser(input)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if r.Method == http.MethodPost || input.Password != "" {
		if err := validatePassword(input.Password); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		user.Password, err = passwordHash(input.Password)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "Cannot secure user password")
			return
		}
		user.Revision, err = randomToken(16)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "Cannot secure user account")
			return
		}
		user.MustChange = true
	}
	d.store.mu.Lock()
	defer d.store.mu.Unlock()
	settings, err := d.store.readSettings()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Cannot read user settings")
		return
	}
	users, err := storedLocalUsers(settings)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Cannot read user settings")
		return
	}
	old, exists := users[user.Username]
	if r.Method == http.MethodPost && exists {
		writeError(w, http.StatusConflict, "A user with this username already exists")
		return
	}
	if r.Method == http.MethodPut && !exists {
		writeError(w, http.StatusNotFound, "User not found")
		return
	}
	if r.Method == http.MethodPut && input.Password == "" {
		user.Password, user.MustChange, user.Revision = old.Password, old.MustChange, old.Revision
	}
	users[user.Username] = user
	settings["local_users"] = users
	if err := d.store.writeSettings(settings); err != nil {
		writeError(w, http.StatusInternalServerError, "Cannot save user settings")
		return
	}
	status := http.StatusOK
	if r.Method == http.MethodPost {
		status = http.StatusCreated
	}
	writeJSON(w, status, map[string]bool{"ok": true})
}

func (d *dashboard) deleteLocalUser(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Username string `json:"username"`
	}
	if !decodeBody(w, r, &input) {
		return
	}
	username := strings.ToLower(strings.TrimSpace(input.Username))
	d.store.mu.Lock()
	defer d.store.mu.Unlock()
	settings, err := d.store.readSettings()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Cannot read user settings")
		return
	}
	users, err := storedLocalUsers(settings)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Cannot read user settings")
		return
	}
	if _, exists := users[username]; !exists {
		writeError(w, http.StatusNotFound, "User not found")
		return
	}
	delete(users, username)
	settings["local_users"] = users
	if err := d.store.writeSettings(settings); err != nil {
		writeError(w, http.StatusInternalServerError, "Cannot save user settings")
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
