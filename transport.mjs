// NEAR AI SDK inference client with bounded gateway responses and TLS group observation.
// The SDK's own pinned Node transport does all networking. This module observes Node's http client
// diagnostics, refuses non-identity or oversized responses before the SDK reads the body, and
// caps the streamed body. A response it did not observe is refused.
import { AsyncLocalStorage } from "node:async_hooks";
import diagnostics from "node:diagnostics_channel";
import { AttestationClient, InferenceClient, verifyGatewayAttestation } from "@nearai/inference-sdk/node";

const MAX_RESPONSE_BYTES = 64 * 1024 * 1024;
const GATEWAY_GET_TIMEOUT_MS = 30_000;
const TESTED_NODE = "v24.22.3";
const TESTED_OPENSSL = "3.5.9";
const als = new AsyncLocalStorage();
let installed = false;

function refuse(code) { const e = new Error(code); e.code = code; return e; }

function tlsGroup(socket) {
  const info = typeof socket?.getEphemeralKeyInfo === "function" ? socket.getEphemeralKeyInfo() : null;
  const name = info?.name;
  if (typeof name !== "string" || name === "") return { group: "unknown", kind: "unknown" };
  const kind = /MLKEM|KYBER/i.test(name) ? "hybrid" : /^(X25519|X448|prime256v1|secp\d+r1)$/.test(name) ? "classical" : "unknown";
  return { group: name, kind };
}

// Published when a request is created, before it is written. A second request in one call is
// refused here so it never dispatches.
function onRequest({ request }) {
  const call = als.getStore();
  if (!call) return;
  if (call.request === undefined) {
    call.request = request;
    // Gateway lookups are GETs. Bound the whole exchange, body included, even if a signal is ignored.
    if (request.method === "GET") {
      const timer = setTimeout(() => { call.error ??= refuse("transport.timeout"); request.destroy(call.error); }, GATEWAY_GET_TIMEOUT_MS);
      request.once("close", () => clearTimeout(timer));
    }
    return;
  }
  call.error ??= refuse("transport.multiple_requests");
  request.destroy(call.error);
}

// Published by the http parser after headers and before the SDK's response callback,
// so no body byte has reached the SDK's gunzip or brotli decoder yet.
function onResponse({ request, response }) {
  const call = als.getStore();
  if (!call) return;
  if (call.request !== request) { call.error ??= refuse("transport.multiple_requests"); response.destroy(call.error); request.destroy(call.error); return; }
  call.observed = true;
  call.tls = tlsGroup(response.socket);
  call.peerAuthorized = response.socket?.authorized === true;
  const coding = String(response.headers["content-encoding"] ?? "identity").trim().toLowerCase();
  const length = response.headers["content-length"];
  let error;
  // A consumer already reading the body means this hook ran too late to gate it.
  if (response.readableFlowing !== null || response.readableLength !== 0) error = refuse("transport.unobserved_response");
  else if (response.statusCode >= 300 && response.statusCode < 400) error = refuse("transport.redirect");
  else if (coding !== "identity") error = refuse("transport.content_encoding");
  else if (length !== undefined && !(Number(length) <= MAX_RESPONSE_BYTES)) error = refuse("transport.response_too_large");
  if (error) { call.error = error; response.destroy(error); request.destroy(error); }
}

function installTransportGuard() {
  if (process.version !== TESTED_NODE || process.versions.openssl !== TESTED_OPENSSL) throw refuse("transport.untested_runtime");
  if (installed) return;
  diagnostics.subscribe("http.client.request.start", onRequest);
  diagnostics.subscribe("http.client.response.finish", onResponse);
  installed = true;
}

function capBody(body, call) {
  let seen = 0;
  return body.pipeThrough(new TransformStream({
    transform(chunk, controller) {
      seen += chunk.byteLength;
      if (seen > MAX_RESPONSE_BYTES) { call.error = refuse("transport.response_too_large"); controller.error(call.error); return; }
      controller.enqueue(chunk);
    },
  }));
}

// Runs one SDK request under observation and returns its response with a capped body.
// Raw and decoded sizes match because only identity coding is accepted, so one cap bounds both.
async function observed(origin, url, send, pick) {
  if (new URL(url).origin !== origin) throw refuse("transport.origin");
  const call = { observed: false };
  let result;
  // After a refusal the SDK may fail on the destroyed socket first; report the refusal.
  try { result = await als.run(call, send); } catch (cause) { throw call.error ?? cause; }
  const response = pick(result);
  if (call.error) { await response.body?.cancel(); throw call.error; }
  if (!call.observed || !call.peerAuthorized) { await response.body?.cancel(); throw refuse("transport.unobserved_response"); }
  const out = new Response(response.body === null ? null : capBody(response.body, call),
    { status: response.status, statusText: response.statusText, headers: response.headers });
  Object.defineProperty(out, "transport", { value: Object.freeze({ ...call.tls }) });
  return { result, response: out };
}

class BoundedAttestationClient extends AttestationClient {
  #origin;
  constructor(options, origin) { super(options); this.#origin = origin; }
  async requestGatewayAttestation(request, capturePeerSpkiFingerprint) {
    // The SDK's captured peer SPKI is passed through unchanged.
    const { result, response } = await observed(this.#origin, request.url,
      () => super.requestGatewayAttestation(request, capturePeerSpkiFingerprint), (r) => r.response);
    return { ...result, response };
  }
}

export class BoundedInferenceClient extends InferenceClient {
  #attestation;
  #origin;

  constructor(options = {}) {
    installTransportGuard();
    if (options.gatewayVerification?.includeSpkiFingerprint === false) throw refuse("transport.spki_binding_required");
    super(options);
    // OHTTP's relay is new URL("/ohttp", baseUrl), so it shares this origin.
    this.#origin = new URL(this.baseUrl).origin;
    this.#attestation = new BoundedAttestationClient(options, this.#origin);
  }

  fetchGatewayAttestation() {
    return this.#attestation.fetchGatewayAttestation({ signingAlgo: this.signingAlgo, includeSpkiFingerprint: true });
  }

  // Authenticated /v1/models through a freshly verified gateway (the client's gatewayVerification policy, as
  // the SDK applies it before inference) and a fetch pinned to that verification's SPKI. Capped raw body.
  async fetchModelCatalog() {
    const policy = this.gatewayOptions.gatewayVerification?.policy;
    if (policy === undefined) throw refuse("transport.catalog_policy");
    const gateway = await this.fetchGatewayAttestation();
    const verified = await verifyGatewayAttestation({ attestation: gateway.attestation, clientBinding: gateway.clientBinding,
      policy, verifiers: this.gatewayOptions.gatewayVerification?.verifiers });
    // Checked again here before any credential is attached.
    const spki = gateway.clientBinding?.spkiFingerprint;
    if (verified.tlsBinding?.kind !== "attested" || verified.tcbStatus !== "UpToDate" || this.signingAlgo !== "ed25519" ||
        verified.signer?.signingAlgo !== "ed25519" || typeof spki !== "string" || spki === "" || verified.tlsBinding.spkiFingerprint !== spki) {
      throw refuse("transport.catalog_unverified");
    }
    const response = await this.createGatewayFetch(spki)(new URL("models", this.baseUrl),
      { method: "GET", headers: this.createCompletionHeaders(new Headers()) });
    if (response.status !== 200) { await response.body?.cancel(); throw refuse("transport.catalog_status"); }
    return response.text();
  }

  createPinnedTlsFetch(spkiFingerprint) {
    const pinned = super.createPinnedTlsFetch(spkiFingerprint);
    return async (input, init) => {
      const request = new Request(input, init);
      return (await observed(this.#origin, request.url, () => pinned(request), (r) => r)).response;
    };
  }
}

// Process-wide standard fetch policy for the standalone verifier only. The SDK's NVIDIA and Intel
// evidence checks use global fetch; this limits it to their fixed HTTPS authorities and methods
// with no redirects, identity coding, a byte cap and a
// timeout. Everything else through global fetch is denied. Not installed on import.
const EVIDENCE_TIMEOUT_MS = 30_000;
const EVIDENCE_RULES = [
  ["https://api.trustedservices.intel.com", "GET", null], // PCCS lookups carry query parameters
  ["https://certificates.trustedservices.intel.com", "GET", "/IntelSGXRootCA.der"], // root CA CRL check in PCS mode
  ["https://nras.attestation.nvidia.com", "POST", "/v3/attest/gpu"],
  ["https://nras.attestation.nvidia.com", "GET", "/.well-known/jwks.json"],
];
// AMD KDS for Turin SNP checks: CRL and chain without query, or one VCEK with the exact SPL query.
const AMD_KDS = "https://kdsintf.amd.com";
const SPL = "(0|[1-9][0-9]{0,2})";
const AMD_VCEK_QUERY = new RegExp("^\\?fmcSPL=" + SPL + "&blSPL=" + SPL + "&teeSPL=" + SPL + "&snpSPL=" + SPL + "&ucodeSPL=" + SPL + "$");
function amdKdsAllowed(url, method) {
  if (url.origin !== AMD_KDS || method !== "GET") return false;
  if (url.pathname === "/vcek/v1/Turin/crl" || url.pathname === "/vcek/v1/Turin/cert_chain") return url.search === "";
  const spl = /^\/vcek\/v1\/Turin\/[0-9a-f]{16}$/.test(url.pathname) ? AMD_VCEK_QUERY.exec(url.search) : null;
  return spl !== null && spl.slice(1).every((n) => Number(n) <= 255);
}
let evidencePolicy = false;

export function installEvidencePolicy() {
  installTransportGuard();
  if (evidencePolicy) return;
  const standardFetch = globalThis.fetch;
  globalThis.fetch = async function evidenceFetch(input, init) {
    let request;
    try { request = new Request(input, init); } catch { throw refuse("transport.evidence_denied"); }
    const url = new URL(request.url);
    const allowed = EVIDENCE_RULES.some(([o, m, p]) => url.origin === o && request.method === m && (p === null || (url.pathname === p && url.search === ""))) || amdKdsAllowed(url, request.method);
    if (!allowed || url.username || url.password || request.headers.has("authorization") || request.headers.has("cookie") || ["proxy-authorization", "api-key", "x-api-key"].some((h) => request.headers.has(h))) {
      throw refuse("transport.evidence_denied");
    }
    const headers = new Headers(request.headers);
    headers.set("accept-encoding", "identity");
    const body = request.method === "GET" ? undefined : await request.arrayBuffer();
    const response = await standardFetch(url, { method: request.method, headers, body, redirect: "manual", credentials: "omit",
      signal: AbortSignal.any([request.signal, AbortSignal.timeout(EVIDENCE_TIMEOUT_MS)]) });
    const coding = (response.headers.get("content-encoding") ?? "identity").trim().toLowerCase();
    const length = response.headers.get("content-length");
    let error;
    if (response.type === "opaqueredirect" || (response.status >= 300 && response.status < 400)) error = refuse("transport.redirect");
    else if (coding !== "identity") error = refuse("transport.content_encoding");
    else if (length !== null && !(Number(length) <= MAX_RESPONSE_BYTES)) error = refuse("transport.response_too_large");
    if (error) { await response.body?.cancel(); throw error; }
    return new Response(response.body === null ? null : capBody(response.body, {}),
      { status: response.status, statusText: response.statusText, headers: response.headers });
  };
  evidencePolicy = true;
}
