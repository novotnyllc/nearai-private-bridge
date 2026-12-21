import { AsyncLocalStorage } from 'node:async_hooks';
import { BoundedInferenceClient, observeGpuThrottling, PolicyRefusal } from './transport.mjs';

// Upper bound on the raw model report read before the SDK decodes it.
export const MAX_MODEL_REPORT_BYTES = 8 * 1024 * 1024;

const reportCapture = new AsyncLocalStorage();

const policyError = code => new PolicyRefusal(code);
const hexKey = (value) => typeof value === 'string' ? value.toLowerCase().replace(/^0x/, '') : undefined;
const deepFreeze = (value) => {
  if (value && typeof value === 'object') Object.values(Object.freeze(value)).forEach(deepFreeze);
  return value;
};

// Maximum age of verified evidence at the moment of dispatch.
export const ATTESTATION_MAX_AGE_MS = 300_000;

// Both bounds, so a clock moving backwards cannot make evidence look fresh.
const isFresh = (verifiedAt) => {
  const age = Date.now() - verifiedAt;
  return age >= 0 && age < ATTESTATION_MAX_AGE_MS;
};

export const POLICY_OPTIONS = deepFreeze({
  baseUrl: 'https://cloud-api.near.ai/v1/',
  signingAlgo: 'ed25519',
  e2ee: true,
  e2eeVersion: 4,
  modelKeyMode: 'ephemeral',
  ohttp: true,
  maxRetries: 0,
  attestationCacheTimeToLiveMs: ATTESTATION_MAX_AGE_MS,
  responseCacheTimeToLiveMs: 60_000,
  gatewayVerification: { includeSpkiFingerprint: true, policy: { acceptedTcbStatuses: ['UpToDate'] } },
  modelVerification: { policy: { acceptedTcbStatuses: ['UpToDate'], gpuEvidence: 'required' } }
});

const RELAY_URL = new URL("/ohttp", POLICY_OPTIONS.baseUrl);
const CHAT_URL = new URL("chat/completions", POLICY_OPTIONS.baseUrl).href;

// Inner Chat request as RC1 hands it to the transport, checked before OHTTP encapsulation.
export async function checkChatEnvelope(request, model, selectedKey) {
  if (request.method !== "POST" || request.url !== CHAT_URL) throw policyError("envelope_destination");
  const h = request.headers;
  if (h.get("x-encryption-version") !== "4" || h.get("x-key-mode") !== "ephemeral" || h.get("x-signing-algo") !== "ed25519" ||
      hexKey(h.get("x-model-pub-key") ?? undefined) !== hexKey(selectedKey)) throw policyError("envelope_headers");
  let body;
  try { body = JSON.parse(await request.text()); } catch { throw policyError("envelope_body"); }
  if (Object.keys(body ?? {}).sort().join() !== "encrypted_request,model,stream" || body.model !== model || body.stream !== false ||
      typeof body.encrypted_request !== "string" || body.encrypted_request === "") throw policyError("envelope_body");
}

export async function readCapped(response, limit = MAX_MODEL_REPORT_BYTES) {
  if (Number(response.headers.get('content-length')) > limit) {
    await response.body?.cancel().catch(() => {});
    throw policyError('report_too_large');
  }
  const chunks = [];
  let size = 0;
  // Throwing inside for-await cancels the underlying stream.
  for await (const chunk of response.body ?? []) {
    size += chunk.byteLength;
    if (size > limit) throw policyError('report_too_large');
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}

// Shape and evidence-type gate on the original report, run before RC1 decodes or verifies anything.
export function checkRawReport(text, model) {
  const dstackFlags = [];
  let parsed;
  try { parsed = JSON.parse(text); } catch { throw policyError('report_malformed'); }
  const raw = parsed?.model_attestations;
  if (!Array.isArray(raw) || raw.length === 0) throw policyError('report_malformed');
  const keys = raw.map((entry) => {
    const key = hexKey(entry?.signing_public_key);
    if (!/^[0-9a-f]{64}$/.test(key ?? '') || entry.key_mode !== 'ephemeral' || entry.signing_algo !== 'ed25519' || entry.model_name !== model) {
      throw policyError('candidate_malformed');
    }
    // Exactly one CPU evidence form, decided by the SDK the same way: a hex dstack attestation with an empty
    // or absent intel_quote, or a bare Intel quote. Both present is ambiguous because RC1 ignores the quote.
    const dstack = entry.dstack_attestation;
    const quote = entry.intel_quote;
    const viaDstack = typeof dstack === 'string' && /^(?:[0-9a-f]{2})+$/i.test(dstack) && (quote === undefined || quote === '');
    const viaQuote = dstack === undefined && typeof quote === 'string' && quote !== '';
    dstackFlags.push(viaDstack);
    if (!viaDstack && !viaQuote) {
      throw policyError('candidate_cpu_evidence');
    }
    if (typeof entry.nvidia_payload !== 'string' || entry.nvidia_payload === '') throw policyError('candidate_gpu_evidence');
    return key;
  });
  return Object.assign(keys, { dstack: dstackFlags });
}

// RC1 verifies candidates with Promise.allSettled and drops failed or malformed entries,
// so the surviving list alone cannot prove every advertised candidate passed.
export function enforceCompleteVerifiedSet({ model, rawReports, session }) {
  if (rawReports.length !== 1) throw policyError('report_count');
  const rawKeys = checkRawReport(rawReports[0], model);
  const { gateway, models = [] } = session?.attestationResult ?? {};
  if (gateway?.tlsBinding?.kind !== 'attested' || gateway.tcbStatus !== 'UpToDate') throw policyError('gateway_policy');
  if (models.length !== rawKeys.length) throw policyError('candidate_unverified');
  // Verified results keep report order, so an ordered match also checks multiplicity.
  models.forEach((result, index) => {
    if (result?.gpuEvidence !== 'verified' || result.tcbStatus !== 'UpToDate' || result.signer?.signingAlgo !== 'ed25519') {
      throw policyError('candidate_policy');
    }
    // Exactly one authenticated runtime measurement reported by RC1: a TDX OS image hash, or a 48-byte AMD SNP
    // launch measurement that RC1 only returns after verifying the SNP report, accepted only for dstack evidence.
    const { osImageHash, snpLaunchMeasurement } = result.deployment?.runtimeMeasurements ?? {};
    const tdx = typeof osImageHash === 'string' && osImageHash !== '' && snpLaunchMeasurement === undefined;
    const snp = typeof snpLaunchMeasurement === 'string' && /^[0-9a-f]{96}$/i.test(snpLaunchMeasurement) &&
      osImageHash === undefined && rawKeys.dstack[index] === true;
    if (!tdx && !snp) throw policyError('candidate_cpu_measurement');
    if (hexKey(result.signingPublicKey) !== rawKeys[index]) throw policyError('candidate_set_mismatch');
  });
  const selected = hexKey(session.modelKey?.publicKey);
  if (session.modelKey?.signingAlgo !== 'ed25519' || !rawKeys.includes(selected)) throw policyError('selected_key_unverified');
  const { verifiedAt } = session.attestationResult;
  if (!Number.isFinite(verifiedAt) || verifiedAt > Date.now()) throw policyError('verified_at');
  const send = session.transport.fetch;
  return {
    ...session,
    // Remove RC1 failover to another candidate so a stale key forces a fresh, complete verification.
    nextCandidate: undefined,
    // The SDK only expires cache entries at lookup, so recheck evidence age at the moment of dispatch.
    transport: {
      ...session.transport,
      fetch: async (input, init) => {
        if (!isFresh(verifiedAt)) throw policyError('evidence_expired');
        const request = new Request(input, init);
        await checkChatEnvelope(request.clone(), model, session.modelKey.publicKey);
        return send(request);
      }
    }
  };
}

export const withCompleteSetPolicy = (Base) => class extends Base {
  // Only the credential is caller-supplied, so verifiers, policies and endpoints cannot be loosened.
  constructor({ apiKey } = {}) {
    if (typeof apiKey !== 'string' || apiKey === '') throw policyError('options');
    super(structuredClone({ ...POLICY_OPTIONS, apiKey }));
  }

  createGatewayFetch(peerSpkiFingerprint) {
    const capture = reportCapture.getStore();
    const gatewayFetch = super.createGatewayFetch(peerSpkiFingerprint);
    if (!capture) return gatewayFetch;
    return async (input, init) => {
      const request = new Request(input, init);
      const url = new URL(request.url);
      // Inference and OHTTP relay sends are POSTs that happen after async encryption, so recheck age here.
      // Receipt and evidence lookups are GETs and stay allowed.
      if (request.method !== 'GET' && !isFresh(capture.verifiedAt)) {
        throw policyError('evidence_expired');
      }
      // Every gateway POST must be the OHTTP relay on the fixed origin; checked on the URL only, so the body is not copied.
      if (request.method !== 'GET' && (request.method !== 'POST' || url.origin !== RELAY_URL.origin || url.pathname !== RELAY_URL.pathname || url.search !== '')) {
        throw policyError('relay_destination');
      }
      const response = await gatewayFetch(request);
      if (!capture.open || !url.pathname.endsWith('/attestation/report') || !url.searchParams.has('model')) return response;
      // Error statuses reach RC1 unchanged so it reports the HTTP status; nothing is captured, so admission fails.
      if (!response.ok) return response;
      // Read once under the cap and hand the SDK the same bytes, avoiding an unbounded tee.
      const body = await readCapped(response);
      const text = body.toString('utf8');
      checkRawReport(text, url.searchParams.get('model'));
      capture.reports.push(text);
      return new Response(body, { status: response.status, statusText: response.statusText, headers: response.headers });
    };
  }

  async createVerificationState(model) {
    return observeGpuThrottling(async () => {
      const capture = { open: true, reports: [], verifiedAt: undefined };
      try {
        const session = await reportCapture.run(capture, () => super.createVerificationState(model));
        const guarded = enforceCompleteVerifiedSet({ model, rawReports: capture.reports, session });
        // Bound once to this verification; a later session cannot reassign it.
        Object.defineProperty(capture, 'verifiedAt', { value: guarded.attestationResult.verifiedAt, writable: false });
        return guarded;
      } finally {
        // The cached session's fetch closure outlives verification, so stop capturing and drop the bytes.
        capture.open = false;
        capture.reports = [];
      }
    });
  }
};

export const PolicyInferenceClient = withCompleteSetPolicy(BoundedInferenceClient);
