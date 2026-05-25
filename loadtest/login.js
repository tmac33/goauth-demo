// k6 load test for the login endpoint.
//
// Usage:
//   1. Start the service:   make run
//   2. Seed a test user:    curl localhost:8080/v1/register -d '{"email":"loadtest@example.com","password":"hunter2hunter"}'
//   3. Run:                 k6 run loadtest/login.js
//
// Tweak VUS / DURATION via env: VUS=100 DURATION=60s k6 run loadtest/login.js

import http from 'k6/http';
import { check, sleep } from 'k6';
import { Trend, Rate } from 'k6/metrics';

const loginLatency = new Trend('login_latency_ms', true);
const loginErrors = new Rate('login_errors');

const BASE = __ENV.BASE_URL || 'http://localhost:8080';
const VUS = parseInt(__ENV.VUS || '50', 10);
const DURATION = __ENV.DURATION || '30s';

export const options = {
  scenarios: {
    login: {
      executor: 'constant-vus',
      vus: VUS,
      duration: DURATION,
    },
  },
  thresholds: {
    'http_req_duration{name:login}': ['p(95)<200', 'p(99)<500'],
    'login_errors': ['rate<0.01'],
  },
};

const payload = JSON.stringify({
  email: 'loadtest@example.com',
  password: 'hunter2hunter',
});

const params = {
  headers: { 'Content-Type': 'application/json' },
  tags: { name: 'login' },
};

export default function () {
  const res = http.post(`${BASE}/v1/login`, payload, params);
  loginLatency.add(res.timings.duration);
  const ok = check(res, {
    'status is 200': (r) => r.status === 200,
    'has access_token': (r) => r.json('access_token') !== '',
  });
  loginErrors.add(!ok);
  sleep(0.1);
}
