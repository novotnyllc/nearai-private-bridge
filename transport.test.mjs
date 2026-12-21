// Runs only inside a disposable offline guest with the pinned SDK installed. Generates a throwaway
// localhost certificate in private tmp and trusts it only inside this test process.
import { test, after } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import https from "node:https";
import tls from "node:tls";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createHash, X509Certificate } from "node:crypto";
import { gzipSync } from "node:zlib";
import { syncBuiltinESMExports } from "node:module";
import { AttestationClient } from "@nearai/inference-sdk/node";
import { BoundedInferenceClient, catalogText } from "./transport.mjs";

assert.equal(process.version, "v24.22.3");
assert.equal(process.versions.openssl, "3.5.9");

const dir = mkdtempSync(join(tmpdir(), "transport-cert-"));
after(() => rmSync(dir, { recursive: true, force: true }));
execFileSync("openssl", ["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "1",
  "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost", "-keyout", join(dir, "key.pem"), "-out", join(dir, "cert.pem")],
  { stdio: "ignore" });
const key = readFileSync(join(dir, "key.pem"));
const cert = readFileSync(join(dir, "cert.pem"), "utf8");
tls.setDefaultCACertificates([cert]); // this process only; the guest is discarded afterwards
const spki = createHash("sha256").update(new X509Certificate(cert).publicKey.export({ type: "spki", format: "der" })).digest("hex");
const LIMIT = 64 * 1024 * 1024;
const MiB = Buffer.alloc(1024 * 1024);
let hits = 0;
let lastUrl;

// Observe, without changing, what the SDK's gateway attestation request returned to its caller.
const cloudProto = Object.getPrototypeOf(AttestationClient.prototype);
const originalJson = cloudProto.getGatewayAttestationJson;
let lastPeer;
cloudProto.getGatewayAttestationJson = async function (args) { const r = await originalJson.call(this, args); lastPeer = r.peerSpkiFingerprint; return r; };

function handler(req, res) {
  hits++;
  lastUrl = new URL(req.url, "https://localhost");
  const route = req.url.startsWith("/v1/") ? new URLSearchParams(lastUrl.search).get("x") ?? "/ok" : lastUrl.pathname;
  if (route === "/ok") { res.setHeader("content-type", "application/json"); res.end(JSON.stringify({ ae: req.headers["accept-encoding"] })); }
  else if (route === "/gzip") { res.setHeader("content-encoding", "gzip"); res.end(gzipSync(Buffer.alloc(1024 * 1024))); }
  else if (route === "/big-length") { res.setHeader("content-length", String(LIMIT + 1)); res.flushHeaders(); res.write(MiB); } // client must refuse at headers
  else if (route === "/big-chunked") { for (let i = 0; i < 64; i++) res.write(MiB); res.end(Buffer.alloc(1)); }
  else if (route === "/hang") { /* never answers */ }
  else if (route === "/stall-body") { res.flushHeaders(); res.write("x"); /* body never ends */ }
  else if (route === "/redirect") { res.statusCode = 302; res.setHeader("location", redirectTarget); res.end(); }
  else { res.statusCode = 404; res.end(); }
}
let redirectTarget;
let attestRoute = "/ok";
function serve(opts = {}) {
  return new Promise((resolve, reject) => {
    const server = https.createServer({ key, cert, ...opts }, (req, res) => {
      if (req.url.startsWith("/v1/")) req.url = attestRoute + "?" + req.url.split("?")[1];
      handler(req, res);
    });
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => resolve(server));
  });
}
const origin = (s) => "https://localhost:" + s.address().port;
const client = (s) => new BoundedInferenceClient({ apiKey: "sk-test", baseUrl: origin(s) + "/v1" });
// createGatewayFetch is the SDK's own method; it calls the overridden createPinnedTlsFetch.
const gatewayFetch = (s, fp = spki) => client(s).createGatewayFetch(fp);
const codes = (e) => { const out = []; for (let x = e; x; x = x.cause) out.push(x.code); return out; };

test("refuses construction without SPKI binding", () => {
  assert.throws(() => new BoundedInferenceClient({ apiKey: "sk-test", gatewayVerification: { includeSpkiFingerprint: false } }), { code: "transport.spki_binding_required" });
});

test("pinned gateway fetch succeeds with identity coding and reports the TLS group", async () => {
  const s = await serve();
  try {
    const r = await gatewayFetch(s)(origin(s) + "/ok");
    assert.deepEqual(await r.json(), { ae: "identity" });
    assert.deepEqual({ ...r.transport }, { group: "X25519MLKEM768", kind: "hybrid" });
  } finally { s.close(); s.closeAllConnections(); }
});

test("wrong SPKI is refused by the SDK before any request reaches the handler", async () => {
  const s = await serve();
  const before = hits;
  try {
    await assert.rejects(gatewayFetch(s, "00".repeat(32))(origin(s) + "/ok"), (e) => /spki_fingerprint_mismatch/.test(String(e?.code) + String(e?.message) + JSON.stringify(e)));
    assert.equal(hits, before);
  } finally { s.close(); s.closeAllConnections(); }
});

test("gzip response rejected before SDK inflation", async () => {
  const s = await serve();
  try { await assert.rejects(gatewayFetch(s)(origin(s) + "/gzip"), { code: "transport.content_encoding" }); } finally { s.close(); s.closeAllConnections(); }
});

test("64 MiB declared and streamed caps", async () => {
  const s = await serve();
  try {
    await assert.rejects(gatewayFetch(s)(origin(s) + "/big-length"), { code: "transport.response_too_large" });
    const r = await gatewayFetch(s)(origin(s) + "/big-chunked");
    await assert.rejects(r.arrayBuffer(), { code: "transport.response_too_large" });
  } finally { s.close(); s.closeAllConnections(); }
});

test("concurrent calls keep separate observations", async () => {
  const s = await serve();
  try {
    const f = gatewayFetch(s);
    const [a, b] = await Promise.allSettled([f(origin(s) + "/ok"), f(origin(s) + "/gzip")]);
    assert.equal(a.status, "fulfilled");
    assert.equal(b.reason?.code, "transport.content_encoding");
  } finally { s.close(); s.closeAllConnections(); }
});

for (const [label, opts, group, kind] of [
  ["hybrid-only", { ecdhCurve: "X25519MLKEM768" }, "X25519MLKEM768", "hybrid"],
  ["classical-only", { ecdhCurve: "X25519" }, "X25519", "classical"],
]) {
  test("TLS group on " + label + " peer", async () => {
    const s = await serve(opts);
    try {
      const r = await gatewayFetch(s)(origin(s) + "/ok");
      await r.arrayBuffer();
      assert.deepEqual({ ...r.transport }, { group, kind });
    } finally { s.close(); s.closeAllConnections(); }
  });
}

test("fetchGatewayAttestation goes through the bounded request with SPKI capture", async () => {
  const s = await serve();
  const c = client(s);
  try {
    attestRoute = "/ok"; lastPeer = undefined;
    const before = hits;
    await assert.rejects(c.fetchGatewayAttestation()); // stub report is not a valid attestation
    assert.equal(hits, before + 1);
    assert.equal(lastUrl.searchParams.get("include_tls_fingerprint"), "true");
    assert.equal(lastUrl.searchParams.get("signing_algo"), c.signingAlgo ?? null);
    assert.equal(lastPeer, spki);
    for (const [route, code] of [["/gzip", "transport.content_encoding"], ["/big-length", "transport.response_too_large"], ["/big-chunked", "transport.response_too_large"]]) {
      attestRoute = route;
      await assert.rejects(c.fetchGatewayAttestation(), (e) => codes(e).includes(code));
    }
  } finally { s.close(); s.closeAllConnections(); attestRoute = "/ok"; }
});

test("response the guard did not observe is refused", async () => {
  // Plain HTTP makes the SDK use fetch, which does not publish http.client diagnostics.
  const s = await new Promise((resolve) => { const x = http.createServer(handler); x.listen(0, "127.0.0.1", () => resolve(x)); });
  try {
    const c = new BoundedInferenceClient({ apiKey: "sk-test", baseUrl: "http://127.0.0.1:" + s.address().port + "/v1" });
    await assert.rejects(c.fetchGatewayAttestation(), (e) => codes(e).includes("transport.unobserved_response"));
  } finally { s.close(); s.closeAllConnections(); }
});

test("redirects are refused and the target is never contacted", async () => {
  const s = await serve();
  const other = await serve();
  const before = hits;
  try {
    redirectTarget = origin(other) + "/ok";
    await assert.rejects(gatewayFetch(s)(origin(s) + "/redirect"), { code: "transport.redirect" });
    attestRoute = "/redirect";
    await assert.rejects(client(s).fetchGatewayAttestation(), (e) => codes(e).includes("transport.redirect"));
    assert.equal(hits, before + 2); // only the two redirecting responses
  } finally { attestRoute = "/ok"; for (const x of [s, other]) { x.close(); x.closeAllConnections(); } }
});

test("alternate origin is refused before dispatch", async () => {
  const s = await serve();
  const other = await serve();
  const before = hits;
  try {
    await assert.rejects(gatewayFetch(s)(origin(other) + "/ok"), { code: "transport.origin" });
    await assert.rejects(gatewayFetch(s)("https://127.0.0.1:" + s.address().port + "/ok"), { code: "transport.origin" });
    assert.equal(hits, before);
  } finally { for (const x of [s, other]) { x.close(); x.closeAllConnections(); } }
});

test("a second request inside one call is refused before it dispatches", async () => {
  const s = await serve();
  const original = https.request;
  // Simulates the SDK transport issuing an extra request within the same observed call.
  https.request = function (...args) { const req = original.apply(this, args); original(origin(s) + "/ok?second", { agent: false }).on("error", () => {}).end(); return req; };
  syncBuiltinESMExports();
  const before = hits;
  try {
    await assert.rejects(gatewayFetch(s)(origin(s) + "/ok"), { code: "transport.multiple_requests" });
    await new Promise((r) => setTimeout(r, 100));
    assert.ok(!lastUrl.search.includes("second"));
    assert.ok(hits - before <= 1);
  } finally { https.request = original; syncBuiltinESMExports(); s.close(); s.closeAllConnections(); }
});

test("gateway GETs are time-bounded; caller signal still works", async (t) => {
  const s = await serve();
  const turns = async () => { for (let i = 0; i < 50; i++) await new Promise((r) => setImmediate(r)); };
  try {
    const caller = new AbortController();
    const aborted = gatewayFetch(s)(origin(s) + "/hang", { signal: caller.signal });
    await turns(); caller.abort(new Error("caller"));
    await assert.rejects(aborted, (e) => e?.message === "caller" || e?.name === "AbortError" || codes(e).includes("ABORT_ERR"));
    t.mock.timers.enable({ apis: ["setTimeout"] });
    const hang = gatewayFetch(s)(origin(s) + "/hang");
    attestRoute = "/hang";
    const attest = client(s).fetchGatewayAttestation();
    const stalled = await gatewayFetch(s)(origin(s) + "/stall-body");
    const body = stalled.arrayBuffer();
    await turns();
    t.mock.timers.tick(29_999);
    await turns();
    t.mock.timers.tick(1);
    await assert.rejects(hang, { code: "transport.timeout" });
    await assert.rejects(attest, (e) => codes(e).includes("transport.timeout"));
    await assert.rejects(body);
  } finally { t.mock.timers.reset(); attestRoute = "/ok"; s.close(); s.closeAllConnections(); }
});

// Evidence policy. A test-only mock of the standard fetch records what the policy forwards and
// sends it to a loopback fixture instead, so no external request is possible.
import { createGpuEvidenceVerifier } from "@nearai/inference-sdk/node";
import { installEvidencePolicy } from "./transport.mjs";

test("evidence policy: no side effect on import, fixed authorities only, bounded", async (t) => {
  const standard = globalThis.fetch;
  let evidenceRoute = "/ok";
  const s = await new Promise((resolve) => {
    const x = https.createServer({ key, cert }, (req, res) => { req.url = evidenceRoute; handler(req, res); });
    x.listen(0, "127.0.0.1", () => resolve(x));
  });
  const forwarded = [];
  t.mock.method(globalThis, "fetch", (url, init) => {
    const u = new URL(url);
    forwarded.push({ method: init.method, url: u.href, ae: new Headers(init.headers).get("accept-encoding"), redirect: init.redirect });
    return standard("https://localhost:" + s.address().port + u.pathname + u.search, init);
  });
  try {
    assert.equal(globalThis.fetch.mock.calls.length, 0);
    installEvidencePolicy();
    const jwks = "https://nras.attestation.nvidia.com/.well-known/jwks.json";
    assert.deepEqual(await (await fetch(jwks)).json(), { ae: "identity" });
    assert.deepEqual(forwarded.at(-1), { method: "GET", url: jwks, ae: "identity", redirect: "manual" });
    const n = forwarded.length;
    for (const [url, init] of [
      ["https://example.invalid/x"], ["https://nras.attestation.nvidia.com/v3/attest/gpu"],
      [jwks, { headers: { authorization: "Bearer x" } }], [jwks, { headers: { "x-api-key": "x" } }], [jwks, { headers: { "api-key": "x" } }],
      [jwks + "?x=1"], ["https://cloud-api.near.ai/v1/models"], ["https://cloud-api.near.ai/v1/models?key=x"], ["https://user:pw@api.trustedservices.intel.com/x"],
      ["http://api.trustedservices.intel.com/sgx/x"],
      ["https://kdsintf.amd.com/vcek/v1/Turin/crl?x=1"], ["https://kdsintf.amd.com/vcek/v1/Turin/cert_chain", { method: "POST", body: "x" }],
      ["https://kdsintf.amd.com/vcek/v1/Milan/crl"], ["https://kdsintf.amd.com/vcek/v1/Turin/ABCDEF0123456789?fmcSPL=1&blSPL=2&teeSPL=3&snpSPL=4&ucodeSPL=5"],
      ["https://kdsintf.amd.com/vcek/v1/Turin/0123456789abcde?fmcSPL=1&blSPL=2&teeSPL=3&snpSPL=4&ucodeSPL=5"],
      ["https://kdsintf.amd.com/vcek/v1/Turin/0123456789abcdef"],
      ["https://kdsintf.amd.com/vcek/v1/Turin/0123456789abcdef?blSPL=2&fmcSPL=1&teeSPL=3&snpSPL=4&ucodeSPL=5"],
      ["https://kdsintf.amd.com/vcek/v1/Turin/0123456789abcdef?fmcSPL=256&blSPL=2&teeSPL=3&snpSPL=4&ucodeSPL=5"],
      ["https://kdsintf.amd.com/vcek/v1/Turin/0123456789abcdef?fmcSPL=01&blSPL=2&teeSPL=3&snpSPL=4&ucodeSPL=5"],
      ["https://kdsintf.amd.com/vcek/v1/Turin/0123456789abcdef?fmcSPL=1&blSPL=2&teeSPL=3&snpSPL=4&ucodeSPL=5&x=1"],
      ["https://kdsintf.amd.com/vcek/v1/Turin/0123456789abcdef?fmcSPL=1&blSPL=2&teeSPL=3&snpSPL=4"],
      ["https://kdsintf.amd.com/vcek/v1/Turin/0123456789abcdef?fmcSPL=1&blSPL=2&teeSPL=3&snpSPL=4&ucodeSPL=5", { headers: { authorization: "Bearer x" } }],
      ["http://kdsintf.amd.com/vcek/v1/Turin/crl"], ["https://kdsintf.amd.com:8443/vcek/v1/Turin/crl"],
      ["https://certificates.trustedservices.intel.com/IntelSGXRootCA.der?x=1"], ["https://certificates.trustedservices.intel.com/other.der"],
      ["https://certificates.trustedservices.intel.com/IntelSGXRootCA.der", { method: "POST", body: "x" }],
      ["https://certificates.trustedservices.intel.com/IntelSGXRootCA.der", { headers: { authorization: "Bearer x" } }], ["https://cloud-api.near.ai/v1/chat/completions", { method: "POST", body: "{}" }],
    ]) {
      await assert.rejects(fetch(url, init), { code: "transport.evidence_denied" });
    }
    assert.equal(forwarded.length, n); // denied before forwarding
    for (const amd of ["https://kdsintf.amd.com/vcek/v1/Turin/crl", "https://kdsintf.amd.com/vcek/v1/Turin/cert_chain",
      "https://kdsintf.amd.com/vcek/v1/Turin/0123456789abcdef?fmcSPL=0&blSPL=9&teeSPL=10&snpSPL=99&ucodeSPL=255"]) {
      assert.equal((await fetch(amd)).status, 200);
      assert.deepEqual(forwarded.at(-1), { method: "GET", url: amd, ae: "identity", redirect: "manual" });
    }
    const root = "https://certificates.trustedservices.intel.com/IntelSGXRootCA.der";
    assert.equal((await fetch(root)).status, 200);
    assert.deepEqual(forwarded.at(-1), { method: "GET", url: root, ae: "identity", redirect: "manual" });
    redirectTarget = "https://example.invalid/";
    for (const [route, code] of [["/redirect", "transport.redirect"], ["/gzip", "transport.content_encoding"], ["/big-length", "transport.response_too_large"]]) {
      evidenceRoute = route;
      await assert.rejects(fetch("https://api.trustedservices.intel.com/tdx/certification/v4/tcb?fmspc=00"), { code });
    }
    evidenceRoute = "/big-chunked";
    const big = await fetch("https://api.trustedservices.intel.com/tdx/certification/v4/tcb?fmspc=00");
    await assert.rejects(big.arrayBuffer(), { code: "transport.response_too_large" });
    // The SDK's own NVIDIA verifier goes through the policy and is refused by it.
    evidenceRoute = "/gzip";
    const before = forwarded.length;
    await assert.rejects(createGpuEvidenceVerifier()(JSON.stringify({ nonce: "00".repeat(32), arch: "HOPPER", evidence_list: [] })),
      (e) => codes(e).includes("transport.content_encoding"));
    for (let i = 0; i < 20 && forwarded.length < before + 2; i++) await new Promise((r) => setTimeout(r, 50)); // NRAS and JWKS run in parallel
    assert.deepEqual(forwarded.slice(before).map((f) => f.method + " " + f.url + " " + f.ae).sort(), [
      "GET https://nras.attestation.nvidia.com/.well-known/jwks.json identity",
      "POST https://nras.attestation.nvidia.com/v3/attest/gpu identity",
    ]);
  } finally { s.close(); s.closeAllConnections(); }
});

test("fetchModelCatalog sends nothing when gateway verification fails", async () => {
  const s = await serve();
  class Unverified extends BoundedInferenceClient {
    async fetchGatewayAttestation() { return { attestation: {}, clientBinding: { nonce: "00".repeat(32), spkiFingerprint: spki } }; }
  }
  const c = new Unverified({ apiKey: "sk-test", baseUrl: origin(s) + "/v1/", gatewayVerification: { includeSpkiFingerprint: true, policy: { acceptedTcbStatuses: ["UpToDate"] } } });
  const before = hits;
  try {
    await assert.rejects(c.fetchModelCatalog());
    assert.equal(hits, before);
  } finally { s.close(); s.closeAllConnections(); }
});

test("fetchModelCatalog refuses a client without a gateway policy before any request", async () => {
  const s = await serve();
  const c = new BoundedInferenceClient({ apiKey: "sk-test", baseUrl: origin(s) + "/v1/", gatewayVerification: { includeSpkiFingerprint: true } });
  const before = hits;
  try {
    await assert.rejects(c.fetchModelCatalog(), { code: "transport.catalog_policy" });
    assert.equal(hits, before);
  } finally { s.close(); s.closeAllConnections(); }
});

test("catalog keeps HTTP throttling and rejects partial responses before parsing", async () => {
  for (const [status, headers] of [[429, {}], [206, {}], [200, { link: '<page2>; rel="next"' }],
    [200, { "content-range": "items 0-2/4" }]]) {
    const response = new Response("sensitive", { status, headers });
    await assert.rejects(catalogText(response), { status, code: status === 200 ? "transport.catalog_partial" : "transport.catalog_status" });
    assert.equal(response.bodyUsed, true);
  }
  assert.equal(await catalogText(new Response("complete")), "complete");
});
