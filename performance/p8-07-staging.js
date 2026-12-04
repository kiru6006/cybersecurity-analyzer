import http from "k6/http";
import { check } from "k6";
import { Counter, Rate, Trend } from "k6/metrics";

const baseUrl = __ENV.BASE_URL;
const persona = __ENV.PERSONA_USER_ID || "usr-apex-soc";
const duration = __ENV.DURATION || "60s";
const ingestRate = Number(__ENV.INGEST_RATE || 500);
const concurrentUsers = Number(__ENV.CONCURRENT_USERS || 100);

if (!baseUrl) {
  throw new Error("BASE_URL must point to the isolated staging API");
}

const ingestEvents = new Counter("p8_ingest_events");
const requestFailures = new Rate("p8_request_failures");
const readLatency = new Trend("p8_read_latency", true);

export const options = {
  scenarios: {
    ingest: {
      executor: "constant-arrival-rate",
      exec: "ingest",
      rate: ingestRate,
      timeUnit: "1s",
      duration,
      preAllocatedVUs: 100,
      maxVUs: 1000,
    },
    analyst_readers: {
      executor: "constant-vus",
      exec: "analystRead",
      vus: concurrentUsers,
      duration,
    },
  },
  thresholds: {
    p8_request_failures: ["rate<0.01"],
    p8_read_latency: ["p(95)<300"],
    dropped_iterations: ["count==0"],
  },
};

export function setup() {
  const response = http.post(
    `${baseUrl}/api/v1/auth/token`,
    JSON.stringify({ user_id: persona }),
    { headers: { "Content-Type": "application/json" } },
  );
  if (!check(response, { "staging login succeeded": (item) => item.status === 200 })) {
    throw new Error(`Unable to authenticate staging persona: HTTP ${response.status}`);
  }
  return { token: response.json("access_token") };
}

function headers(data) {
  return {
    Authorization: `Bearer ${data.token}`,
    "Content-Type": "application/json",
  };
}

export function ingest(data) {
  const unique = `${__VU}-${__ITER}-${Date.now()}`;
  const payload = {
    asset_id: "ast-upi-recon-worker",
    VulnerabilityID: `CVE-2026-${unique}`,
    PkgName: "p8-load-probe",
    InstalledVersion: "1.0.0",
    FixedVersion: "1.0.1",
    Severity: "HIGH",
    Target: `p8-load-${unique}:latest`,
    Title: "P8-07 isolated staging throughput probe",
  };
  const response = http.post(
    `${baseUrl}/api/v1/ingest/trivy`,
    JSON.stringify(payload),
    { headers: headers(data), tags: { operation: "ingest" } },
  );
  const passed = check(response, { "ingest accepted": (item) => item.status === 200 });
  requestFailures.add(!passed);
  if (passed) ingestEvents.add(1);
}

export function analystRead(data) {
  const paths = [
    "/api/v1/findings",
    "/api/v1/graph/overview",
    "/api/v1/governance/overview",
  ];
  const response = http.get(`${baseUrl}${paths[__ITER % paths.length]}`, {
    headers: headers(data),
    tags: { operation: "analyst-read" },
  });
  const passed = check(response, { "analyst read succeeded": (item) => item.status === 200 });
  requestFailures.add(!passed);
  readLatency.add(response.timings.duration);
}

export function handleSummary(data) {
  const metric = (name, field, fallback = 0) => data.metrics[name]?.values?.[field] ?? fallback;
  const report = {
    environment: "staging",
    run_id: __ENV.RUN_ID || `p8-07-${Date.now()}`,
    base_url: baseUrl,
    duration,
    ingest_events_per_second: metric("p8_ingest_events", "rate"),
    concurrent_users: concurrentUsers,
    read_p95_ms: metric("p8_read_latency", "p(95)"),
    request_error_rate_pct: metric("p8_request_failures", "rate") * 100,
    dropped_iterations: metric("dropped_iterations", "count"),
    raw_thresholds_passed: Object.values(data.metrics)
      .flatMap((item) => Object.values(item.thresholds || {}))
      .every((threshold) => threshold.ok),
  };
  return { "p8-07-load-report.json": JSON.stringify(report, null, 2) };
}
