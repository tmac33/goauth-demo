// k6 load test for the refresh endpoint.
//
// Each VU logs in once at setup, then hammers /v1/refresh.
// Because refresh tokens rotate (single-use), each iteration must use the freshly returned token.

import http from 'k6/http';
import { check } from 'k6';
import { Trend, Rate } from 'k6/metrics';

const refreshLatency = new Trend('refresh_latency_ms', true);
const refreshErrors = new Rate('refresh_errors');

const BASE = __ENV.BASE_URL || 'http://localhost:8080';

export const options = {
  scenarios: {
    refresh: {
      executor: 'per-vu-iterations',
      vus: parseInt(__ENV.VUS || '20', 10),
      iterations: parseInt(__ENV.ITERATIONS || '50', 10),
      maxDuration: '60s',
    },
  },
  thresholds: {
    'refresh_errors': ['rate<0.01'],
  },
};

export function setup() {
  // login once to seed each VU with a refresh token
  const payload = JSON.stringify({ email: 'loadtest@example.com', password: 'hunter2hunter' });
  const res = http.post(`${BASE}/v1/login`, payload, { headers: { 'Content-Type': 'application/json' } });
  if (res.status !== 200) throw new Error(`login failed: ${res.status} ${res.body}`);
  return { refreshToken: res.json('refresh_token') };
}

export default function (data) {
  let token = data.refreshToken;
  const payload = JSON.stringify({ refresh_token: token });
  const res = http.post(`${BASE}/v1/refresh`, payload, {
    headers: { 'Content-Type': 'application/json' },
    tags: { name: 'refresh' },
  });
  refreshLatency.add(res.timings.duration);
  const ok = check(res, { 'status is 200': (r) => r.status === 200 });
  refreshErrors.add(!ok);
  if (ok) {
    data.refreshToken = res.json('refresh_token'); // rotate
  }
}
