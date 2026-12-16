package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"image/png"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func testDashboard(t *testing.T, agents map[string]agentConfig) (*dashboard, *dashboardStore) {
	t.Helper()
	store, err := openDashboardStoreAt(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.close(); err != nil {
			t.Errorf("close dashboard store: %v", err)
		}
	})
	return newDashboard(store, dashboardConfig{Agents: agents, PollSeconds: 15}), store
}

func request(t *testing.T, handler http.Handler, method, path string, body any, cookie *http.Cookie) *httptest.ResponseRecorder {
	t.Helper()
	var content bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&content).Encode(body); err != nil {
			t.Fatal(err)
		}
	}
	req := httptest.NewRequest(method, path, &content)
	if method != http.MethodGet && method != http.MethodHead {
		req.Header.Set("X-Requested-With", "NodeSentinel")
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if cookie != nil {
		req.AddCookie(cookie)
	}
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, req)
	return recorder
}

func loginForTest(t *testing.T, d *dashboard, password string) *http.Cookie {
	t.Helper()
	recorder := request(t, d.handler(), http.MethodPost, "/api/auth/login",
		map[string]string{"password": password}, nil)
	if recorder.Code != http.StatusOK {
		t.Fatalf("login status = %d, want 200: %s", recorder.Code, recorder.Body.String())
	}
	for _, cookie := range recorder.Result().Cookies() {
		if cookie.Name == sessionCookieName {
			return cookie
		}
	}
	t.Fatal("login did not set a session cookie")
	return nil
}

func TestFail2BanNotificationText(t *testing.T) {
	tests := []struct {
		message string
		want    []string
	}{
		{"NOTICE [sshd] Ban 192.0.2.1", []string{"gesperrt", "server-a", "sshd", "192.0.2.1"}},
		{"NOTICE [web-login] Unban 2001:db8::1", []string{"entsperrt", "server-a", "web-login", "2001:db8::1"}},
		{"unexpected event", []string{"server-a", "unexpected event"}},
	}
	for _, tt := range tests {
		t.Run(tt.message, func(t *testing.T) {
			got := notificationText("server-a", map[string]any{"type": "fail2ban", "message": tt.message})
			for _, want := range tt.want {
				if !strings.Contains(got, want) {
					t.Errorf("notificationText() = %q, missing %q", got, want)
				}
			}
		})
	}
}

func TestFail2BanLogCollectionWithoutJournal(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "fail2ban.log")
	start := time.Date(2026, 12, 16, 11, 0, 0, 0, time.Local)
	line := func(at time.Time, action, ip string) string {
		return at.Format("2006-01-02 15:04:05,000") + " fail2ban.actions [123]: NOTICE [sshd] " + action + " " + ip + "\n"
	}
	if err := os.WriteFile(path+".1", []byte(line(start.Add(time.Second), "Ban", "192.0.2.1")), 0600); err != nil {
		t.Fatal(err)
	}
	content := line(start.Add(2*time.Second), "Restore Ban", "192.0.2.1") +
		line(start.Add(3*time.Second), "Unban", "192.0.2.1") +
		line(start.Add(10*time.Second), "Ban", "192.0.2.2")
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("NODESENTINEL_ENABLE_JOURNAL", "0")
	t.Setenv("NODESENTINEL_FAIL2BAN_LOG_PATH", path)
	a := &agent{}
	events, err := a.collectEvents(context.Background(), start.Unix(), start.Add(5*time.Second).Unix(), []string{"fail2ban"}, false)
	if err != nil || len(events) != 2 {
		t.Fatalf("collected events = %v, error = %v", events, err)
	}
	if !strings.Contains(fmt.Sprint(events[0]["message"]), "Ban 192.0.2.1") ||
		!strings.Contains(fmt.Sprint(events[1]["message"]), "Unban 192.0.2.1") {
		t.Fatalf("unexpected events: %v", events)
	}
	t.Setenv("NODESENTINEL_FAIL2BAN_LOG_PATH", filepath.Join(dir, "missing.log"))
	if _, err := a.collectEvents(context.Background(), start.Unix(), start.Add(time.Minute).Unix(), []string{"fail2ban"}, false); err == nil {
		t.Fatal("missing Fail2Ban log was not reported")
	}
	if err := os.WriteFile(path, []byte(line(start.Add(time.Second), "Other Ban", "192.0.2.3")), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readFail2BanLog(context.Background(), path, start.Unix(), start.Add(time.Minute).Unix()); err == nil {
		t.Fatal("unsupported Fail2Ban event format was not reported")
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if err := file.Truncate(maxFail2BanLogSize + 1); err != nil {
		file.Close()
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := readFail2BanLog(context.Background(), path, start.Unix(), start.Add(time.Minute).Unix()); err == nil {
		t.Fatal("oversized Fail2Ban log was not reported")
	}
}

func TestDashboardIconAlignment(t *testing.T) {
	for _, name := range []string{"icon-192.png", "icon-512.png", "icon-maskable-512.png"} {
		t.Run(name, func(t *testing.T) {
			file, err := os.Open(filepath.Join("..", "..", "frontend", "icons", name))
			if err != nil {
				t.Fatal(err)
			}
			defer file.Close()
			img, err := png.Decode(file)
			if err != nil {
				t.Fatal(err)
			}
			bounds := img.Bounds()
			minX, maxX := bounds.Max.X, bounds.Min.X
			for y := bounds.Min.Y; y < bounds.Max.Y; y++ {
				for x := bounds.Min.X; x < bounds.Max.X; x++ {
					r, g, b, a := img.At(x, y).RGBA()
					if a <= 127*257 || !((g > 110*257 && g*10 > r*14 && g*10 > b*11) || (r > 180*257 && r*10 > g*12 && g > 50*257)) {
						continue
					}
					if x < minX {
						minX = x
					}
					if x > maxX {
						maxX = x
					}
					if name == "icon-maskable-512.png" {
						dx, dy := 2*x-(bounds.Dx()-1), 2*y-(bounds.Dy()-1)
						diameter := bounds.Dx() * 4 / 5
						if dx*dx+dy*dy > diameter*diameter {
							t.Fatalf("icon artwork at %d,%d is outside the maskable safe zone", x, y)
						}
					}
				}
			}
			offset := minX + maxX - (bounds.Dx() - 1)
			if minX > maxX || offset < -4 || offset > 4 {
				t.Errorf("icon artwork is not horizontally centered: x=%d..%d, width=%d", minX, maxX, bounds.Dx())
			}
		})
	}
}

func TestDashboardBrandAssets(t *testing.T) {
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(filepath.Join(dir, "..", "..")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Chdir(dir); err != nil {
			t.Errorf("restore working directory: %v", err)
		}
	})

	handler := (&dashboard{}).handler()
	page := request(t, handler, http.MethodGet, "/", nil, nil)
	if page.Code != http.StatusOK {
		t.Fatalf("dashboard page status = %d", page.Code)
	}
	for _, path := range []string{
		"/icons/nodesentinel-mark.svg", "/icons/favicon.ico", "/icons/favicon.svg",
		"/icons/apple-touch-icon.png", "/icons/site.webmanifest",
	} {
		if !strings.Contains(page.Body.String(), `"`+path+`"`) {
			t.Errorf("dashboard page does not reference %s", path)
		}
	}

	for _, asset := range []struct {
		name   string
		width  int
		height int
	}{
		{"nodesentinel-mark.svg", 0, 0},
		{"favicon.svg", 0, 0},
		{"favicon.ico", 0, 0},
		{"apple-touch-icon.png", 180, 180},
		{"icon-192.png", 192, 192},
		{"icon-512.png", 512, 512},
		{"icon-maskable-512.png", 512, 512},
	} {
		recorder := request(t, handler, http.MethodGet, "/icons/"+asset.name, nil, nil)
		want, err := os.ReadFile(filepath.Join("frontend", "icons", asset.name))
		if err != nil {
			t.Fatal(err)
		}
		if recorder.Code != http.StatusOK || !bytes.Equal(recorder.Body.Bytes(), want) {
			t.Errorf("GET %s: status = %d or content does not match", asset.name, recorder.Code)
		}
		if asset.width != 0 {
			config, err := png.DecodeConfig(bytes.NewReader(recorder.Body.Bytes()))
			if err != nil || config.Width != asset.width || config.Height != asset.height {
				t.Errorf("%s dimensions = %dx%d, err = %v; want %dx%d", asset.name, config.Width, config.Height, err, asset.width, asset.height)
			}
		}
	}

	manifest := request(t, handler, http.MethodGet, "/icons/site.webmanifest", nil, nil)
	if manifest.Code != http.StatusOK || manifest.Header().Get("Content-Type") != "application/manifest+json" {
		t.Fatalf("manifest response = %d, Content-Type = %q", manifest.Code, manifest.Header().Get("Content-Type"))
	}
	var data struct {
		StartURL string `json:"start_url"`
		Display  string `json:"display"`
		Icons    []struct {
			Src string `json:"src"`
		} `json:"icons"`
	}
	if err := json.Unmarshal(manifest.Body.Bytes(), &data); err != nil {
		t.Fatal(err)
	}
	if data.StartURL != "/" || data.Display != "standalone" || len(data.Icons) != 3 {
		t.Fatalf("unexpected manifest: %+v", data)
	}
	for _, icon := range data.Icons {
		if got := request(t, handler, http.MethodGet, icon.Src, nil, nil).Code; got != http.StatusOK {
			t.Errorf("manifest icon %s status = %d", icon.Src, got)
		}
	}
	if got := request(t, handler, http.MethodGet, "/icons/unknown.png", nil, nil).Code; got != http.StatusNotFound {
		t.Errorf("unknown asset status = %d, want 404", got)
	}
	if got := request(t, handler, http.MethodGet, "/api/dashboard", nil, nil).Code; got != http.StatusUnauthorized {
		t.Errorf("unauthenticated dashboard status = %d, want 401", got)
	}
}

func TestAgentAuthenticationAndEventQueryValidation(t *testing.T) {
	t.Setenv("NODESENTINEL_AGENT_KEY", "a-strong-agent-key")
	service, err := newAgent()
	if err != nil {
		t.Fatal(err)
	}
	handler := service.handler()
	for _, test := range []struct {
		path   string
		status int
	}{
		{"/api/health", http.StatusUnauthorized},
		{"/api/events?since=-1&until=5&types=docker", http.StatusUnauthorized},
	} {
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, test.path, nil))
		if recorder.Code != test.status {
			t.Errorf("GET %s status = %d, want %d", test.path, recorder.Code, test.status)
		}
	}
	req := httptest.NewRequest(http.MethodGet, "/api/health", nil)
	req.Header.Set("X-Agent-Key", "a-strong-agent-key")
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, req)
	if recorder.Code != http.StatusOK || !strings.Contains(recorder.Body.String(), `"ok":true`) {
		t.Fatalf("authenticated health = %d %s", recorder.Code, recorder.Body.String())
	}
	req = httptest.NewRequest(http.MethodGet, "/api/events?since=5&until=5&types=docker", nil)
	req.Header.Set("X-Agent-Key", "a-strong-agent-key")
	recorder = httptest.NewRecorder()
	handler.ServeHTTP(recorder, req)
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("invalid event query status = %d, want 400", recorder.Code)
	}
}

func TestDashboardAuthenticationAndOriginProtection(t *testing.T) {
	d, store := testDashboard(t, nil)
	hash, err := passwordHash("correct-password")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.writeSettings(map[string]any{"password": hash}); err != nil {
		t.Fatal(err)
	}
	handler := d.handler()
	if got := request(t, handler, http.MethodGet, "/api/dashboard", nil, nil).Code; got != http.StatusUnauthorized {
		t.Fatalf("unauthenticated dashboard status = %d, want 401", got)
	}
	invalidOrigin := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"password":"correct-password"}`))
	invalidOrigin.Header.Set("Origin", "https://evil.example")
	invalidOrigin.Header.Set("Content-Type", "application/json")
	invalidOrigin.Header.Set("X-Requested-With", "NodeSentinel")
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, invalidOrigin)
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("cross-origin login status = %d, want 403", recorder.Code)
	}
	cookie := loginForTest(t, d, "correct-password")
	if !cookie.HttpOnly || cookie.SameSite != http.SameSiteStrictMode {
		t.Fatalf("session cookie is missing security flags: %#v", cookie)
	}
	if got := request(t, handler, http.MethodGet, "/api/dashboard", nil, cookie).Code; got != http.StatusOK {
		t.Fatalf("authenticated dashboard status = %d, want 200", got)
	}
}

func TestProviderSecretsStayHiddenAndArePreserved(t *testing.T) {
	d, store := testDashboard(t, nil)
	hash, err := passwordHash("correct-password")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.writeSettings(map[string]any{"password": hash}); err != nil {
		t.Fatal(err)
	}
	handler := d.handler()
	cookie := loginForTest(t, d, "correct-password")
	payload := map[string]any{
		"enabled": true, "events": []string{"docker"},
		"webhook_url": "https://discord.com/api/webhooks/123/secret-token",
	}
	recorder := request(t, handler, http.MethodPut, "/api/notifications/discord", payload, cookie)
	if recorder.Code != http.StatusOK {
		t.Fatalf("save provider status = %d: %s", recorder.Code, recorder.Body.String())
	}
	get := request(t, handler, http.MethodGet, "/api/notifications/discord", nil, cookie)
	if get.Code != http.StatusOK || strings.Contains(get.Body.String(), "secret-token") {
		t.Fatalf("provider response leaked secret or failed: %d %s", get.Code, get.Body.String())
	}
	payload["webhook_url"] = ""
	recorder = request(t, handler, http.MethodPut, "/api/notifications/discord", payload, cookie)
	if recorder.Code != http.StatusOK {
		t.Fatalf("save provider without replacement status = %d: %s", recorder.Code, recorder.Body.String())
	}
	settings, err := store.readSettings()
	if err != nil {
		t.Fatal(err)
	}
	saved := objectAt(objectAt(settings, "providers"), "discord")
	if saved["webhook_url"] != "https://discord.com/api/webhooks/123/secret-token" {
		t.Fatalf("existing secret was not preserved: %v", saved["webhook_url"])
	}
}

func TestMonitoringAndChecksKeepTheirAPIValidation(t *testing.T) {
	d, store := testDashboard(t, map[string]agentConfig{"host": {URL: "http://agent.invalid"}})
	hash, err := passwordHash("correct-password")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.writeSettings(map[string]any{
		"password": hash,
		"telegram": map[string]any{"enabled": true, "token": "123:abc", "chat_id": "1"},
	}); err != nil {
		t.Fatal(err)
	}
	cookie := loginForTest(t, d, "correct-password")
	handler := d.handler()
	for _, invalid := range []string{"7:35", "24:00", "12:60"} {
		response := request(t, handler, http.MethodPut, "/api/monitoring",
			map[string]any{"daily_report_time": invalid}, cookie)
		if response.Code != http.StatusBadRequest {
			t.Errorf("daily report time %q status = %d, want 400", invalid, response.Code)
		}
	}
	for _, path := range []string{"/api/events?type=unexpected", "/api/events?hours=2", "/api/events?host=missing"} {
		response := request(t, handler, http.MethodGet, path, nil, cookie)
		want := http.StatusBadRequest
		if strings.Contains(path, "host=missing") {
			want = http.StatusNotFound
		}
		if response.Code != want {
			t.Errorf("GET %s status = %d, want %d", path, response.Code, want)
		}
	}
	for _, invalid := range []int{0, 3651} {
		response := request(t, handler, http.MethodPut, "/api/monitoring",
			map[string]any{"event_retention_days": invalid}, cookie)
		if response.Code != http.StatusBadRequest {
			t.Errorf("event retention %d status = %d, want 400", invalid, response.Code)
		}
	}
	for _, invalid := range []map[string]any{
		{"minimum_duration_seconds": -1},
		{"recovery_duration_seconds": 0},
		{"baseline_hours": 169},
		{"sensor_settings": map[string]any{"host": map[string]any{
			"temp1": map[string]any{"threshold": 45, "recovery_threshold": 46},
		}}},
	} {
		response := request(t, handler, http.MethodPut, "/api/monitoring", invalid, cookie)
		if response.Code != http.StatusBadRequest {
			t.Errorf("invalid sensor settings status = %d, want 400: %s", response.Code, response.Body.String())
		}
	}
	if _, err := store.db.Exec(`INSERT INTO temperature_metrics VALUES (?, ?, ?, ?, ?)`,
		"host", "temp1", "CPU sensor", time.Now().Unix(), 72.5); err != nil {
		t.Fatal(err)
	}
	valid := request(t, handler, http.MethodPut, "/api/monitoring",
		map[string]any{"temperature_enabled": true, "daily_report_time": "07:35",
			"thresholds":               map[string]float64{"host": 45},
			"minimum_duration_seconds": 120, "recovery_duration_seconds": 180,
			"sensor_settings": map[string]any{"host": map[string]any{
				"temp1": map[string]any{"enabled": false, "threshold": 70, "recovery_threshold": 65,
					"minimum_duration_seconds": 30, "recovery_duration_seconds": 45},
			}}},
		cookie)
	if valid.Code != http.StatusOK {
		t.Fatalf("valid monitoring settings status = %d: %s", valid.Code, valid.Body.String())
	}
	monitoring := request(t, handler, http.MethodGet, "/api/monitoring", nil, cookie)
	var monitoringSettings struct {
		EventRetentionDays int `json:"event_retention_days"`
		SensorSettings     map[string][]struct {
			ID                string  `json:"id"`
			Enabled           bool    `json:"enabled"`
			Threshold         float64 `json:"threshold"`
			RecoveryThreshold float64 `json:"recovery_threshold"`
			MinimumDuration   int     `json:"minimum_duration_seconds"`
			RecoveryDuration  int     `json:"recovery_duration_seconds"`
		} `json:"sensor_settings"`
		MinimumDurationSeconds  int `json:"minimum_duration_seconds"`
		RecoveryDurationSeconds int `json:"recovery_duration_seconds"`
	}
	if err := json.Unmarshal(monitoring.Body.Bytes(), &monitoringSettings); err != nil {
		t.Fatal(err)
	}
	if monitoringSettings.EventRetentionDays != 30 {
		t.Errorf("default event retention = %d days, want 30", monitoringSettings.EventRetentionDays)
	}
	if monitoringSettings.MinimumDurationSeconds != 120 || monitoringSettings.RecoveryDurationSeconds != 180 {
		t.Errorf("sensor delay settings = %d/%d, want 120/180 seconds",
			monitoringSettings.MinimumDurationSeconds, monitoringSettings.RecoveryDurationSeconds)
	}
	sensors := monitoringSettings.SensorSettings["host"]
	if len(sensors) != 1 || sensors[0].ID != "temp1" || sensors[0].Enabled ||
		sensors[0].Threshold != 70 || sensors[0].RecoveryThreshold != 65 ||
		sensors[0].MinimumDuration != 30 || sensors[0].RecoveryDuration != 45 {
		t.Errorf("sensor settings were not preserved: %+v", sensors)
	}
	checks := map[string]any{"checks": []map[string]any{
		{"name": "web", "type": "tcp", "target": "host.test", "port": 443, "enabled": true},
		{"name": "paused", "type": "dns", "target": "paused.test", "enabled": false},
	}}
	if response := request(t, handler, http.MethodPut, "/api/checks", checks, cookie); response.Code != http.StatusOK {
		t.Fatalf("valid checks status = %d: %s", response.Code, response.Body.String())
	}
	settings, err := store.readSettings()
	if err != nil {
		t.Fatal(err)
	}
	savedChecks := settings["checks"].([]any)
	if len(savedChecks) != 2 {
		t.Fatalf("saved checks = %+v, want 2", savedChecks)
	}
	paused, pausedOK := savedChecks[1].(map[string]any)
	if !pausedOK || boolValue(paused["enabled"]) {
		t.Fatalf("disabled check was not persisted: %+v", savedChecks)
	}

	checks = map[string]any{"checks": []map[string]any{
		{"name": "web", "type": "ping", "target": "-c 5 hostile"},
	}}
	if response := request(t, handler, http.MethodPut, "/api/checks", checks, cookie); response.Code != http.StatusBadRequest {
		t.Fatalf("invalid ping target status = %d, want 400", response.Code)
	}
}

func TestAdvanceSensorAlertDelaysAndRecovery(t *testing.T) {
	start := time.Unix(1_700_000_000, 0)
	state, action := advanceSensorAlert(sensorAlertState{}, 50, 45, 43, time.Minute, 30*time.Second, start, start)
	if action != "" || state.above {
		t.Fatalf("short spike triggered alert: state=%+v action=%q", state, action)
	}
	state, action = advanceSensorAlert(state, 50, 45, 43, time.Minute, 30*time.Second,
		start.Add(time.Minute), start.Add(time.Minute))
	if action != "alert" || !state.above {
		t.Fatalf("sustained high reading did not trigger alert: state=%+v action=%q", state, action)
	}
	state, action = advanceSensorAlert(state, 44, 45, 43, time.Minute, 30*time.Second,
		start.Add(2*time.Minute), start.Add(2*time.Minute))
	if action != "" || !state.above || !state.belowSince.IsZero() {
		t.Fatalf("reading above reset threshold started recovery: state=%+v action=%q", state, action)
	}
	state, action = advanceSensorAlert(state, 42, 45, 43, time.Minute, 30*time.Second,
		start.Add(3*time.Minute), start.Add(3*time.Minute))
	if action != "" || !state.above || state.belowSince.IsZero() {
		t.Fatalf("recovery timer did not start: state=%+v action=%q", state, action)
	}
	state, action = advanceSensorAlert(state, 42, 45, 43, time.Minute, 30*time.Second,
		start.Add(3*time.Minute+30*time.Second), start.Add(3*time.Minute+30*time.Second))
	if action != "recovered" || state.above {
		t.Fatalf("sustained recovery did not clear alert: state=%+v action=%q", state, action)
	}
}

func TestLatestSensorReadingsIgnoresMissingOrStaleValues(t *testing.T) {
	_, store := testDashboard(t, map[string]agentConfig{"host": {URL: "http://agent.invalid"}})
	now := time.Now()
	if _, err := store.db.Exec(`INSERT INTO temperature_metrics VALUES (?, ?, ?, ?, ?)`,
		"host", "stale", "Stale sensor", now.Add(-6*time.Minute).Unix(), 90); err != nil {
		t.Fatal(err)
	}
	readings, err := latestSensorReadings(store.db, "host", now)
	if err != nil {
		t.Fatal(err)
	}
	if len(readings) != 0 {
		t.Fatalf("stale sensor reading was used: %+v", readings)
	}
}

func TestParseProcessTargets(t *testing.T) {
	targets, err := parseProcessTargets("duplicati=duplicati-server,Nextcloud=php-fpm|apache2")
	if err != nil {
		t.Fatal(err)
	}
	if len(targets) != 2 || targets[0].name != "duplicati" ||
		len(targets[1].processes) != 2 || targets[1].processes[1] != "apache2" {
		t.Fatalf("unexpected process targets: %+v", targets)
	}
	for _, invalid := range []string{"bad name=php-fpm", "app=php-fpm,,other=nginx", "app=bad/name"} {
		if _, err := parseProcessTargets(invalid); err == nil {
			t.Errorf("parseProcessTargets(%q) accepted invalid input", invalid)
		}
	}
}

func TestServiceHistoryReturnsProcessMetrics(t *testing.T) {
	d, store := testDashboard(t, map[string]agentConfig{"host": {URL: "http://agent.invalid"}})
	hash, err := passwordHash("correct-password")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.writeSettings(map[string]any{"password": hash}); err != nil {
		t.Fatal(err)
	}
	cookie := loginForTest(t, d, "correct-password")
	slot := time.Now().Unix() / 60 * 60
	if _, err := store.db.Exec(`INSERT INTO service_metrics VALUES (?, ?, ?, ?, ?, ?, ?)`,
		"host", "duplicati", slot, 25.5, 1_073_741_824, 2, 1); err != nil {
		t.Fatal(err)
	}
	response := request(t, d.handler(), http.MethodGet, "/api/history/services?host=host&hours=1", nil, cookie)
	if response.Code != http.StatusOK {
		t.Fatalf("service history status = %d: %s", response.Code, response.Body.String())
	}
	var payload struct {
		Services map[string][]struct {
			CPU          *float64 `json:"cpu"`
			RAMBytes     *float64 `json:"ram_bytes"`
			ProcessCount *float64 `json:"process_count"`
			Running      bool     `json:"running"`
		} `json:"services"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	points := payload.Services["duplicati"]
	if len(points) != 60 {
		t.Fatalf("service history returned %d buckets, want 60", len(points))
	}
	found := false
	for _, point := range points {
		if point.CPU != nil {
			found = true
			if *point.CPU != 25.5 || point.RAMBytes == nil || *point.RAMBytes != 1_073_741_824 ||
				point.ProcessCount == nil || *point.ProcessCount != 2 || !point.Running {
				t.Fatalf("unexpected process history point: %+v", point)
			}
		}
	}
	if !found {
		t.Fatal("service history omitted the stored process sample")
	}
}

func TestBackupRestoreRestoresSettingsAndBothDatabases(t *testing.T) {
	stateDir := t.TempDir()
	store, err := openDashboardStoreAt(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.writeSettings(map[string]any{"theme": "dark", "providers": map[string]any{
		"webhook": map[string]any{"token": "private-value"},
	}}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.Exec(`INSERT INTO metrics VALUES (?, ?, ?, ?, ?, ?)`,
		"host", 100, 10, 20, 30, 40); err != nil {
		t.Fatal(err)
	}
	if _, err := store.monitorDB.Exec(`INSERT INTO samples VALUES (?, ?, ?)`, "host", 100, 40); err != nil {
		t.Fatal(err)
	}
	d := newDashboard(store, dashboardConfig{Agents: map[string]agentConfig{}})
	backup, err := d.createBackup(context.Background())
	if err != nil {
		store.close()
		t.Fatalf("create backup: %v", err)
	}
	backupFile, err := backupPath(stateDir, backup.ID)
	if err != nil {
		store.close()
		t.Fatal(err)
	}
	if err := validateBackupArchive(stateDir, backupFile); err != nil {
		store.close()
		t.Fatalf("validate created backup: %v", err)
	}
	if err := store.close(); err != nil {
		t.Fatal(err)
	}

	store, err = openDashboardStoreAt(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.writeSettings(map[string]any{"theme": "light"}); err != nil {
		store.close()
		t.Fatal(err)
	}
	if _, err := store.db.Exec(`INSERT INTO metrics VALUES (?, ?, ?, ?, ?, ?)`,
		"host", 200, 80, 80, 80, 80); err != nil {
		store.close()
		t.Fatal(err)
	}
	if err := store.close(); err != nil {
		t.Fatal(err)
	}
	marker, err := json.Marshal(map[string]string{"id": backup.ID})
	if err != nil {
		t.Fatal(err)
	}
	if err := writePrivateFileAtomic(stateDir, pendingRestoreFile, marker); err != nil {
		t.Fatal(err)
	}
	if err := applyPendingBackupRestore(stateDir); err != nil {
		t.Fatalf("apply backup restore: %v", err)
	}
	restored, err := openDashboardStoreAt(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	defer restored.close()
	settings, err := restored.readSettings()
	if err != nil {
		t.Fatal(err)
	}
	if objectAt(objectAt(settings, "providers"), "webhook")["token"] != "private-value" {
		t.Fatalf("settings were not restored: %+v", settings)
	}
	var metricCount, sampleCount int
	if err := restored.db.QueryRow(`SELECT COUNT(*) FROM metrics WHERE time=100`).Scan(&metricCount); err != nil {
		t.Fatal(err)
	}
	if err := restored.db.QueryRow(`SELECT COUNT(*) FROM metrics WHERE time=200`).Scan(&sampleCount); err != nil {
		t.Fatal(err)
	}
	if metricCount != 1 || sampleCount != 0 {
		t.Fatalf("metrics were not restored, original=%d mutated=%d", metricCount, sampleCount)
	}
	if err := restored.monitorDB.QueryRow(`SELECT COUNT(*) FROM samples WHERE time=100`).Scan(&sampleCount); err != nil {
		t.Fatal(err)
	}
	if sampleCount != 1 {
		t.Fatalf("monitoring database was not restored, sample count=%d", sampleCount)
	}
}

func TestBackupEntryNameRejectsPathTraversal(t *testing.T) {
	for _, name := range []string{
		"../manifest.json",
		`..\manifest.json`,
		"/manifest.json",
		`C:\manifest.json`,
	} {
		if safeName, ok := backupEntryName(name); ok {
			t.Errorf("backupEntryName(%q) = %q, true; want rejection", name, safeName)
		}
	}
}

func TestBackupRestoreMigratesLegacySQLiteData(t *testing.T) {
	stateDir := t.TempDir()
	metricsDB, err := openSQLite(filepath.Join(stateDir, "metrics.sqlite3"))
	if err != nil {
		t.Fatal(err)
	}
	monitorDB, err := openSQLite(filepath.Join(stateDir, "monitoring.sqlite3"))
	if err != nil {
		metricsDB.Close()
		t.Fatal(err)
	}
	legacyOpen := true
	t.Cleanup(func() {
		if legacyOpen {
			if err := metricsDB.Close(); err != nil {
				t.Errorf("close legacy metrics database: %v", err)
			}
			if err := monitorDB.Close(); err != nil {
				t.Errorf("close legacy monitoring database: %v", err)
			}
		}
	})
	if _, err := metricsDB.Exec(`CREATE TABLE metrics (
		host TEXT NOT NULL, time INTEGER NOT NULL, cpu REAL, ram REAL, disk REAL, temperature REAL,
		PRIMARY KEY(host, time))`); err != nil {
		t.Fatal(err)
	}
	if _, err := metricsDB.Exec(`INSERT INTO metrics VALUES ('host', 120, 10, 20, 30, 40)`); err != nil {
		t.Fatal(err)
	}
	for _, statement := range []string{
		`CREATE TABLE samples (host TEXT, time REAL, temperature REAL)`,
		`CREATE TABLE events (host TEXT, kind TEXT, time REAL, event_id TEXT PRIMARY KEY)`,
		`CREATE TABLE cursors (host TEXT, kind TEXT, started INTEGER, until_time INTEGER, PRIMARY KEY(host, kind))`,
		`CREATE TABLE temperatures (host TEXT PRIMARY KEY, above INTEGER, last_sent REAL)`,
		`CREATE TABLE reports (host TEXT, day TEXT, PRIMARY KEY(host, day))`,
		`CREATE TABLE provider_temperatures (host TEXT, provider TEXT, above INTEGER, last_sent REAL, PRIMARY KEY(host, provider))`,
	} {
		if _, err := monitorDB.Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := monitorDB.Exec(`INSERT INTO samples VALUES ('host', 120, 40)`); err != nil {
		t.Fatal(err)
	}
	if _, err := monitorDB.Exec(`INSERT INTO reports VALUES ('host', '2026-12-01')`); err != nil {
		t.Fatal(err)
	}
	if _, err := monitorDB.Exec(`INSERT INTO provider_temperatures VALUES ('host', 'telegram', 1, 120)`); err != nil {
		t.Fatal(err)
	}
	settings, err := json.Marshal(map[string]any{"theme": "dark"})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stateDir, "settings.json"), settings, 0600); err != nil {
		t.Fatal(err)
	}
	legacyStore := &dashboardStore{db: metricsDB, monitorDB: monitorDB, stateDir: stateDir}
	backup, err := newDashboard(legacyStore, dashboardConfig{}).createBackup(context.Background())
	if err != nil {
		t.Fatalf("create legacy backup: %v", err)
	}
	if err := legacyStore.close(); err != nil {
		t.Fatal(err)
	}
	legacyOpen = false
	marker, err := json.Marshal(map[string]string{"id": backup.ID})
	if err != nil {
		t.Fatal(err)
	}
	if err := writePrivateFileAtomic(stateDir, pendingRestoreFile, marker); err != nil {
		t.Fatal(err)
	}
	restored, err := openDashboardStoreAt(stateDir)
	if err != nil {
		t.Fatalf("restore and migrate legacy databases: %v", err)
	}
	defer restored.close()

	var count int
	if err := restored.db.QueryRow(`SELECT COUNT(*) FROM metrics WHERE host='host' AND time=120`).Scan(&count); err != nil || count != 1 {
		t.Fatalf("legacy metrics after restore = %d, err=%v", count, err)
	}
	if err := restored.monitorDB.QueryRow(`SELECT COUNT(*) FROM provider_sensor_temperatures
		WHERE host='host' AND sensor='__aggregate__' AND provider='telegram' AND above=1`).Scan(&count); err != nil || count != 1 {
		t.Fatalf("migrated sensor alert state = %d, err=%v", count, err)
	}
	if err := restored.monitorDB.QueryRow(`SELECT COUNT(*) FROM provider_reports
		WHERE host='host' AND provider='telegram' AND day='2026-12-01'`).Scan(&count); err != nil || count != 1 {
		t.Fatalf("migrated report state = %d, err=%v", count, err)
	}
	if err := restored.monitorDB.QueryRow(`SELECT COUNT(*) FROM migrations`).Scan(&count); err != nil || count != 2 {
		t.Fatalf("applied migration count = %d, err=%v", count, err)
	}
}

func TestDashboardUsesExistingHistoryDatabase(t *testing.T) {
	state := t.TempDir()
	path := filepath.Join(state, "metrics.sqlite3")
	db, err := openSQLite(path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(`CREATE TABLE metrics (host TEXT NOT NULL, time INTEGER NOT NULL, cpu REAL, ram REAL, disk REAL, temperature REAL, PRIMARY KEY(host, time))`)
	if err == nil {
		_, err = db.Exec(`INSERT INTO metrics VALUES ('host', 120, 10, 20, 30, 40)`)
	}
	if closeErr := db.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		t.Fatal(err)
	}
	store, err := openDashboardStoreAt(state)
	if err != nil {
		t.Fatal(err)
	}
	defer store.close()
	var count int
	if err := store.db.QueryRow(`SELECT COUNT(*) FROM metrics WHERE host='host' AND time=120`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("existing history rows = %d, want 1", count)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("metrics database permissions = %o, want 600", info.Mode().Perm())
	}
}

func TestHistorySupportsPlannedRangesAndTemperatureSensors(t *testing.T) {
	d, store := testDashboard(t, map[string]agentConfig{"host": {URL: "http://agent.invalid"}})
	hash, err := passwordHash("correct-password")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.writeSettings(map[string]any{"password": hash}); err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix() / 60 * 60
	if _, err := store.db.Exec(`INSERT INTO metrics VALUES (?, ?, ?, ?, ?, ?)`, "host", now, 12, 34, 56, 42); err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.Exec(`INSERT INTO temperature_metrics VALUES (?, ?, ?, ?, ?)`,
		"host", "coretemp_core_0", "coretemp_core_0", now, 42.5); err != nil {
		t.Fatal(err)
	}
	cookie := loginForTest(t, d, "correct-password")
	for _, hours := range []int{1, 3, 6, 9, 12, 15, 18, 21, 24, 48, 168, 336, 720} {
		response := request(t, d.handler(), http.MethodGet, fmt.Sprintf("/api/history?host=host&hours=%d", hours), nil, cookie)
		if response.Code != http.StatusOK {
			t.Errorf("%d-hour history status = %d: %s", hours, response.Code, response.Body.String())
			continue
		}
		var payload struct {
			BucketSeconds int `json:"bucket_seconds"`
			Sensors       []struct {
				ID     string `json:"id"`
				Points []struct {
					Temperature *float64 `json:"temperature"`
				} `json:"points"`
			} `json:"sensors"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
			t.Errorf("%d-hour response decode: %v", hours, err)
			continue
		}
		if payload.BucketSeconds != historyBuckets[hours] {
			t.Errorf("%d-hour bucket = %d, want %d", hours, payload.BucketSeconds, historyBuckets[hours])
		}
		if len(payload.Sensors) != 1 || payload.Sensors[0].ID != "coretemp_core_0" {
			t.Errorf("%d-hour sensor history = %+v", hours, payload.Sensors)
		}
		containerResponse := request(t, d.handler(), http.MethodGet,
			fmt.Sprintf("/api/history/containers?host=host&hours=%d", hours), nil, cookie)
		if containerResponse.Code != http.StatusOK {
			t.Errorf("%d-hour container history status = %d: %s", hours, containerResponse.Code, containerResponse.Body.String())
		}
	}
}

func TestHistoryMarksMissingBucketsAndMetricSamples(t *testing.T) {
	d, store := testDashboard(t, map[string]agentConfig{"host": {URL: "http://agent.invalid"}})
	hash, err := passwordHash("correct-password")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.writeSettings(map[string]any{"password": hash}); err != nil {
		t.Fatal(err)
	}
	sampleTime := time.Now().Unix()/60*60 - 60
	for _, sample := range []struct {
		at                   int64
		cpu, ram, disk, temp any
	}{
		{sampleTime - 120, 10, 20, 30, 40},
		{sampleTime, 25, nil, nil, nil},
	} {
		if _, err := store.db.Exec(`INSERT INTO metrics VALUES (?, ?, ?, ?, ?, ?)`,
			"host", sample.at, sample.cpu, sample.ram, sample.disk, sample.temp); err != nil {
			t.Fatal(err)
		}
	}
	cookie := loginForTest(t, d, "correct-password")
	response := request(t, d.handler(), http.MethodGet, "/api/history?host=host&hours=1", nil, cookie)
	if response.Code != http.StatusOK {
		t.Fatalf("history status = %d: %s", response.Code, response.Body.String())
	}
	var payload struct {
		Points []struct {
			Time     int64           `json:"time"`
			Complete bool            `json:"complete"`
			Missing  map[string]bool `json:"missing"`
		} `json:"points"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	pointAt := func(timestamp int64) (struct {
		Time     int64           `json:"time"`
		Complete bool            `json:"complete"`
		Missing  map[string]bool `json:"missing"`
	}, bool) {
		for _, point := range payload.Points {
			if point.Time == timestamp {
				return point, true
			}
		}
		return struct {
			Time     int64           `json:"time"`
			Complete bool            `json:"complete"`
			Missing  map[string]bool `json:"missing"`
		}{}, false
	}
	partial, ok := pointAt(sampleTime)
	if !ok || !partial.Complete || partial.Missing["cpu"] || !partial.Missing["ram"] ||
		!partial.Missing["disk"] || !partial.Missing["temperature"] {
		t.Fatalf("partial sample bucket = %+v, found=%v", partial, ok)
	}
	gap, ok := pointAt(sampleTime - 60)
	if !ok || gap.Complete || !gap.Missing["cpu"] || !gap.Missing["ram"] {
		t.Fatalf("missing bucket = %+v, found=%v", gap, ok)
	}
}

func TestMonitoringRetentionPrunesEventsAndReportsByConfiguredDays(t *testing.T) {
	d, store := testDashboard(t, nil)
	if err := store.writeSettings(map[string]any{"monitoring": map[string]any{"event_retention_days": 2}}); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	old := now.AddDate(0, 0, -3)
	recent := now.AddDate(0, 0, -1)
	for _, sample := range []struct {
		day   time.Time
		event string
	}{
		{old, "old-event"}, {recent, "recent-event"},
	} {
		if _, err := store.monitorDB.Exec(`INSERT INTO events VALUES (?, ?, ?, ?)`,
			"host", "docker", sample.day.Unix(), sample.event); err != nil {
			t.Fatal(err)
		}
		day := sample.day.Format("2006-01-02")
		if _, err := store.monitorDB.Exec(`INSERT INTO reports VALUES (?, ?)`, "host", day); err != nil {
			t.Fatal(err)
		}
		if _, err := store.monitorDB.Exec(`INSERT INTO provider_reports VALUES (?, ?, ?)`, "host", "telegram", day); err != nil {
			t.Fatal(err)
		}
		if _, err := store.monitorDB.Exec(`INSERT INTO provider_check_reports VALUES (?, ?)`, "webhook", day); err != nil {
			t.Fatal(err)
		}
		if _, err := store.monitorDB.Exec(`INSERT INTO check_results
			(name, type, target, time, success, down) VALUES ('check', 'http', 'https://example.test', ?, 1, 0)`,
			sample.day.Unix()); err != nil {
			t.Fatal(err)
		}
	}
	if err := d.monitorOnce(context.Background(), now); err != nil {
		t.Fatal(err)
	}
	for _, query := range []struct {
		sql  string
		args []any
	}{
		{`SELECT COUNT(*) FROM events WHERE event_id=?`, []any{"old-event"}},
		{`SELECT COUNT(*) FROM reports WHERE day=?`, []any{old.Format("2006-01-02")}},
		{`SELECT COUNT(*) FROM provider_reports WHERE day=?`, []any{old.Format("2006-01-02")}},
		{`SELECT COUNT(*) FROM provider_check_reports WHERE provider='webhook' AND day=?`, []any{old.Format("2006-01-02")}},
		{`SELECT COUNT(*) FROM check_results WHERE time=?`, []any{old.Unix()}},
	} {
		var count int
		if err := store.monitorDB.QueryRow(query.sql, query.args...).Scan(&count); err != nil {
			t.Fatal(err)
		}
		if count != 0 {
			t.Errorf("expired retention row count = %d, want 0", count)
		}
	}
}

func TestReachabilityResultsPersistFailureStateAcrossRestart(t *testing.T) {
	var responseStatus atomic.Int32
	responseStatus.Store(http.StatusServiceUnavailable)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(int(responseStatus.Load()))
	}))
	defer server.Close()

	d, store := testDashboard(t, nil)
	if err := store.writeSettings(map[string]any{"checks": []map[string]any{
		{"name": "web", "type": "http", "target": server.URL, "notify": false},
	}}); err != nil {
		t.Fatal(err)
	}
	start := time.Now().Unix()
	if _, err := store.monitorDB.Exec(`INSERT INTO check_results
		(name, type, target, time, success, down) VALUES ('web', 'http', ?, ?, 0, 0)`,
		server.URL, start-300); err != nil {
		t.Fatal(err)
	}
	for index := int64(0); index < 2; index++ {
		if err := d.evaluateChecks(context.Background(), start+index); err != nil {
			t.Fatalf("evaluate failing check: %v", err)
		}
	}
	restarted := newDashboard(store, dashboardConfig{})
	if err := restarted.evaluateChecks(context.Background(), start+2); err != nil {
		t.Fatalf("evaluate after dashboard restart: %v", err)
	}
	restarted.mu.Lock()
	down := boolValue(restarted.checkStatus["web"]["down"])
	restarted.mu.Unlock()
	if !down {
		t.Fatal("persisted failure streak was lost across dashboard restart")
	}
	responseStatus.Store(http.StatusOK)
	if err := restarted.evaluateChecks(context.Background(), start+3); err != nil {
		t.Fatalf("evaluate recovered check: %v", err)
	}
	restarted.mu.Lock()
	recovered := boolValue(restarted.checkStatus["web"]["ok"]) && !boolValue(restarted.checkStatus["web"]["down"])
	restarted.mu.Unlock()
	if !recovered {
		t.Fatal("successful check did not clear the persisted outage state")
	}
	var resultCount int
	if err := store.monitorDB.QueryRow(`SELECT COUNT(*) FROM check_results WHERE name='web'`).Scan(&resultCount); err != nil {
		t.Fatal(err)
	}
	if resultCount != 5 {
		t.Fatalf("persisted check results = %d, want 5", resultCount)
	}
}

func TestDailyReachabilityReportSummarizesOutagesAndUsesLocalDate(t *testing.T) {
	previousLocation := time.Local
	time.Local = time.FixedZone("Test/West", -7*60*60)
	t.Cleanup(func() { time.Local = previousLocation })

	d, store := testDashboard(t, nil)
	localNow := time.Date(2026, 12, 2, 0, 30, 0, 0, time.Local)
	since := localNow.Unix() - 86400
	checks := []map[string]any{
		{"name": "web", "type": "http", "target": "https://example.test/health?token=private", "enabled": true},
		{"name": "database", "type": "tcp", "target": "db.example", "port": float64(5432), "enabled": true},
		{"name": "fresh", "type": "dns", "target": "new.example", "enabled": true},
		{"name": "paused", "type": "http", "target": "https://paused.example", "enabled": false},
	}
	if err := store.writeSettings(map[string]any{"checks": checks}); err != nil {
		t.Fatal(err)
	}
	for _, sample := range []struct {
		name    string
		time    int64
		success int
		down    int
		latency any
	}{
		{"web", since + 60, 1, 0, 50},
		{"web", since + 120, 0, 0, nil},
		{"web", since + 180, 0, 1, nil},
		{"web", since + 240, 0, 1, nil},
		{"web", since + 300, 1, 0, 90},
		{"web", localNow.Unix() - 60, 1, 0, 100},
		{"database", since + 60, 0, 1, nil},
		{"database", since + 120, 0, 1, nil},
		{"database", localNow.Unix() - 60, 0, 1, nil},
		{"paused", since + 60, 0, 1, nil},
		{"removed", since + 60, 0, 1, nil},
	} {
		target, kind := "https://example.test/health?token=private", "http"
		if sample.name == "database" {
			target, kind = "db.example", "tcp"
		} else if sample.name == "paused" {
			target = "https://paused.example"
		} else if sample.name == "removed" {
			target = "https://removed.example"
		}
		if _, err := store.monitorDB.Exec(`INSERT INTO check_results
			(name, type, target, time, success, down, latency_ms) VALUES (?, ?, ?, ?, ?, ?, ?)`,
			sample.name, kind, target, sample.time, sample.success, sample.down, sample.latency); err != nil {
			t.Fatal(err)
		}
	}
	messages := make(chan string, 2)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload struct {
			Message string `json:"message"`
		}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Errorf("decode notification: %v", err)
		}
		messages <- payload.Message
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	providers := map[string]map[string]any{"webhook": {"webhook_url": server.URL}}
	if err := d.sendDailyReports(context.Background(), providers, localNow, "00:00"); err != nil {
		t.Fatal(err)
	}
	if len(messages) != 1 {
		t.Fatalf("daily reachability notifications = %d, want 1", len(messages))
	}
	message := <-messages
	for _, expected := range []string{
		"🌐 Erreichbarkeitsbericht · letzte 24 Stunden",
		"🟡 web · HTTP · Wiederhergestellt",
		"   Ziel: https://example.test/health",
		"Verfügbarkeit: 50.0% · erfolgreich: 3/6 · Messungen: 6/1440",
		"Ø Antwortzeit: 80 ms",
		"Ausfallverlauf:",
		"🔴 database · TCP · Ausfall läuft",
		"⚪ fresh · DNS · Keine Messdaten",
	} {
		if !strings.Contains(message, expected) {
			t.Errorf("daily reachability report missing %q:\n%s", expected, message)
		}
	}
	for _, excluded := range []string{"private", "paused", "removed"} {
		if strings.Contains(message, excluded) {
			t.Errorf("daily reachability report includes %q:\n%s", excluded, message)
		}
	}
	var reportDay string
	if err := store.monitorDB.QueryRow(`SELECT day FROM provider_check_reports WHERE provider='webhook'`).Scan(&reportDay); err != nil {
		t.Fatal(err)
	}
	if reportDay != "2026-12-02" {
		t.Fatalf("report day = %q, want local date 2026-12-02", reportDay)
	}
	if err := d.sendDailyReports(context.Background(), providers, localNow.Add(time.Minute), "00:00"); err != nil {
		t.Fatal(err)
	}
	if len(messages) != 0 {
		t.Fatalf("same-day report was sent %d times, want once", len(messages))
	}
}

func TestDailyReachabilityReportSanitizesLinesAndRespectsMessageLimit(t *testing.T) {
	d, _ := testDashboard(t, nil)
	checks := make([]map[string]any, 50)
	for i := range checks {
		checks[i] = map[string]any{
			"name":   fmt.Sprintf("check-%02d\nforged line", i),
			"type":   "dns",
			"target": strings.Repeat("target", 100),
		}
	}
	message, err := d.buildDailyCheckReport(checks, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(message, "\nforged line") {
		t.Fatal("check name introduced a new report line")
	}
	if got := len([]rune(message)); got > 3500 {
		t.Fatalf("report length = %d runes, want at most 3500", got)
	}
	if !strings.Contains(message, "Weitere Prüfungen wegen der Nachrichtenlänge ausgelassen.") {
		t.Fatal("oversized report does not disclose that checks were omitted")
	}
}

func TestTemperatureSensorLabelsAndAggregate(t *testing.T) {
	if got := temperatureSensorLabel("coretemp_core_0"); got != "core 0" {
		t.Errorf("temperature sensor label = %q, want %q", got, "core 0")
	}
	if got := temperatureSensorLabel("temperature"); got != "temperature" {
		t.Errorf("temperature sensor fallback label = %q, want %q", got, "temperature")
	}
	got, ok := maxTemperature([]map[string]any{
		{"temperature_c": 41.2},
		{"temperature_c": 48.7},
	}).(float64)
	if !ok || got != 48.7 {
		t.Errorf("maximum temperature = %v, want 48.7", got)
	}
	if got := maxTemperature(nil); got != nil {
		t.Errorf("maximum temperature without sensors = %v, want nil", got)
	}
}

func TestAgentURLNormalization(t *testing.T) {
	for input, expected := range map[string]string{
		"http://one:9100/api/metrics": "http://one:9100",
		"https://two:9100/":           "https://two:9100",
	} {
		if got := normalizeAgentURL(input); got != expected {
			t.Errorf("normalizeAgentURL(%q) = %q, want %q", input, got, expected)
		}
	}
}

func TestPBKDF2MatchesPythonCompatibleSHA256Vector(t *testing.T) {
	got := hex.EncodeToString(pbkdf2SHA256([]byte("password"), []byte("salt"), 1, 32))
	want := "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
	if got != want {
		t.Fatalf("PBKDF2-SHA256 = %s, want %s", got, want)
	}
}

func TestTrustedProxyRequiresConfiguredSource(t *testing.T) {
	t.Setenv("NODESENTINEL_TRUSTED_PROXIES", "127.0.0.1,192.0.2.0/24")
	if !trustedProxy("127.0.0.1:8080") || !trustedProxy("192.0.2.42:8080") {
		t.Fatal("configured proxy IP or subnet was not trusted")
	}
	if trustedProxy("198.51.100.8:8080") {
		t.Fatal("unconfigured client was trusted as a proxy")
	}
}

func TestAgentRequestsDoNotFollowRedirects(t *testing.T) {
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if r.URL.Path == "/api/metrics" {
			http.Redirect(w, r, "/redirected", http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	d, _ := testDashboard(t, nil)
	d.agentKey = "agent-secret-key"
	response, err := d.agentRequest(t.Context(), agentConfig{URL: server.URL}, "/api/metrics")
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusFound || requests != 1 {
		t.Fatalf("agent redirect response = %d, requests = %d; expected 302 and no follow", response.StatusCode, requests)
	}
}
