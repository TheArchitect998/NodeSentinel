import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const indexPath = path.join(root, 'frontend', 'index.html');
let cpu = 28;
let checks = [{ name: 'website', type: 'http', target: 'https://example.test/health', enabled: true, notify: true }];

function dashboardData() {
  return Object.fromEntries(Array.from({ length: 10 }, (_, index) => {
    const name = `host-${index + 1}`;
    return [name, {
      online: true,
      cpu_percent: cpu,
      ram_percent: 42,
      storage_percent: 51,
      storage_free_bytes: 4_294_967_296,
      temperature_c: 48.5,
      ufw: { active: true, raw: `Status: active\nRules for ${name}` },
      fail2ban: { active: true, jails: ['sshd'], details: { sshd: 'Currently banned: 0' } },
      docker: [],
      docker_error: '',
      docker_stats: { available: true, containers: [] },
      services: { available: true, reason: '', targets: [
        { name: 'duplicati', process_count: 1, cpu_percent: 2, ram_bytes: 12_345_678, status: 'running' }
      ] },
      smart: { available: false, devices: [], reason: 'not configured' },
      zfs: { available: false, pools: [], reason: 'not configured' },
      battery: null
    }];
  }));
}

function sendJSON(response, status, value) {
  response.writeHead(status, { 'content-type': 'application/json; charset=utf-8' });
  response.end(JSON.stringify(value));
}

const server = createServer(async (request, response) => {
  const url = new URL(request.url, 'http://127.0.0.1:4173');
  if (request.method === 'POST' && url.pathname === '/__test/state') {
    let body = '';
    for await (const chunk of request) body += chunk;
    cpu = JSON.parse(body).cpu;
    sendJSON(response, 200, { ok: true });
    return;
  }
  if (request.method === 'GET' && url.pathname === '/') {
    response.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
    response.end(await readFile(indexPath));
    return;
  }
  if (request.method === 'GET' && url.pathname === '/api/auth/status') {
    sendJSON(response, 200, { authenticated: true, configured: true });
    return;
  }
  if (request.method === 'GET' && url.pathname === '/api/dashboard') {
    sendJSON(response, 200, dashboardData());
    return;
  }
  if (request.method === 'GET' && url.pathname === '/api/telegram') {
    sendJSON(response, 200, { enabled: false, chat_id: '', token_configured: false, events: [], delivery_paused: false });
    return;
  }
  if (request.method === 'GET' && url.pathname.startsWith('/api/notifications/')) {
    sendJSON(response, 200, {
      enabled: false, delivery_paused: false, events: [], token_configured: false,
      topic_configured: false, user_key_configured: false, server_url: '', host: '',
      sender: '', recipient: '', webhook_url: '', chat_id: ''
    });
    return;
  }
  if (request.method === 'GET' && url.pathname === '/api/monitoring') {
    sendJSON(response, 200, {
      temperature_enabled: false, hardware_enabled: false, daily_report: false,
      daily_report_time: '12:00', event_retention_days: 30, thresholds: { 'host-1': 45 },
      sensor_settings: { 'host-1': [{
        id: 'temp1', name: 'CPU sensor', enabled: true, threshold: 70, recovery_threshold: 65,
        minimum_duration_seconds: 120, recovery_duration_seconds: 90
      }] }, minimum_duration_seconds: 300, recovery_duration_seconds: 300,
      baseline_enabled: false, baseline_hours: 24, baseline_minimum_delta: 5
    });
    return;
  }
  if (request.method === 'GET' && url.pathname === '/api/backups') {
    sendJSON(response, 200, { backups: [] });
    return;
  }
  if (request.method === 'GET' && url.pathname === '/api/checks') {
    sendJSON(response, 200, { checks });
    return;
  }
  if (request.method === 'PUT' && url.pathname === '/api/checks') {
    let body = '';
    for await (const chunk of request) body += chunk;
    checks = JSON.parse(body).checks;
    sendJSON(response, 200, { ok: true });
    return;
  }
  if (request.method === 'GET' && url.pathname === '/api/events') {
    sendJSON(response, 200, { events: [], errors: {} });
    return;
  }
  if (url.pathname.startsWith('/icons/')) {
    try {
      const icon = path.basename(url.pathname);
      response.writeHead(200);
      response.end(await readFile(path.join(root, 'frontend', 'icons', icon)));
    } catch {
      response.writeHead(404);
      response.end();
    }
    return;
  }
  response.writeHead(404);
  response.end();
});

server.listen(4173, '127.0.0.1');
