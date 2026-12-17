import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import test from 'node:test';
import { InferenceClient } from '@nearai/inference-sdk/node';
import { checkChatEnvelope, ATTESTATION_MAX_AGE_MS, enforceCompleteVerifiedSet, POLICY_OPTIONS, readCapped, withCompleteSetPolicy } from './inference.mjs';

const model = 'deepseek-ai/DeepSeek-V4.1-Flash-1214-abliterated';
const newKey = () => generateKeyPairSync('ed25519').publicKey.export({ format: 'der', type: 'spki' }).subarray(-32).toString('hex');
const [k1, k2, k3] = [newKey(), newKey(), newKey()];
const entry = (key, extra = {}) => ({
  signing_public_key: key, key_mode: 'ephemeral', signing_algo: 'ed25519', model_name: model, intel_quote: 'synthetic', nvidia_payload: 'synthetic', ...extra
});
const verified = (key, extra = {}) => ({ signingPublicKey: key, gpuEvidence: 'verified', tcbStatus: 'UpToDate', signer: { signingAlgo: 'ed25519' },
  deployment: { runtimeMeasurements: { osImageHash: 'aa'.repeat(32) } }, ...extra });
const report = (...entries) => JSON.stringify({ model_attestations: entries });
const gateway = { tlsBinding: { kind: 'attested' }, tcbStatus: 'UpToDate' };
const session = (models, selected = k1, verifiedAt = Date.now()) => ({
  attestationResult: { gateway, models, verifiedAt }, modelKey: { signingAlgo: 'ed25519', publicKey: selected },
  nextCandidate: () => ({}), transport: { fetch: () => {} }
});
const rejects = (code, rawReports, s) => assert.throws(() => enforceCompleteVerifiedSet({ model, rawReports, session: s }), { code });

test('complete ordered set passes, keeps duplicate replicas and drops failover', () => {
  const out = enforceCompleteVerifiedSet({ model, rawReports: [report(entry(k1), entry(k1), entry(k2))], session: session([verified(k1), verified(k1), verified(k2)]) });
  assert.equal(out.nextCandidate, undefined);
});

test('candidate sets RC1 would silently narrow are rejected', () => {
  rejects('candidate_unverified', [report(entry(k1), entry(k2), entry(k3))], session([verified(k1), verified(k2)]));
  rejects('candidate_unverified', [report(entry(k1), entry(k1))], session([verified(k1)]));
  rejects('candidate_set_mismatch', [report(entry(k1), entry(k2))], session([verified(k2), verified(k1)]));
  rejects('candidate_set_mismatch', [report(entry(k1), entry(k2))], session([verified(k1), verified(k3)]));
  rejects('selected_key_unverified', [report(entry(k1))], session([verified(k1)], k2));
});

test('malformed candidates the RC1 partial decoder would discard are rejected', () => {
  rejects('candidate_malformed', [report(entry(k1), { key_mode: 'ephemeral' })], session([verified(k1)]));
  rejects('candidate_malformed', [report(entry(k1), entry(k2, { model_name: model.replace('1214', '1017') }))], session([verified(k1)]));
  rejects('candidate_malformed', [report(entry(k1, { signing_algo: 'ecdsa' }))], session([verified(k1)]));
  rejects('candidate_malformed', [report(entry('abcd'))], session([verified('abcd')]));
  rejects('candidate_malformed', [report(entry(k1 + '00'))], session([verified(k1 + '00')]));
  rejects('candidate_malformed', [report(entry('zz'.repeat(32)))], session([verified('zz'.repeat(32))]));
  rejects('report_malformed', ['{'], session([verified(k1)]));
  rejects('report_malformed', [report()], session([]));
  rejects('report_count', [], session([verified(k1)]));
  rejects('report_count', [report(entry(k1)), report(entry(k1))], session([verified(k1)]));
});

test('candidates need exactly one Intel TDX quote and an NVIDIA payload', () => {
  rejects('candidate_cpu_evidence', [report(entry(k1, { intel_quote: undefined }))], session([verified(k1)]));
  rejects('candidate_cpu_evidence', [report(entry(k1, { intel_quote: '' }))], session([verified(k1)]));
  rejects('candidate_cpu_evidence', [report(entry(k1, { dstack_attestation: 'amd' }))], session([verified(k1)]));
  rejects('candidate_cpu_evidence', [report(entry(k1, { dstack_attestation: 'abcd' }))], session([verified(k1)]));
  rejects('candidate_cpu_evidence', [report(entry(k1, { intel_quote: '', dstack_attestation: 'abc' }))], session([verified(k1)]));
  rejects('candidate_cpu_measurement', [report(entry(k1))], session([verified(k1, { deployment: { runtimeMeasurements: {} } })]));
  rejects('candidate_cpu_measurement', [report(entry(k1))], session([verified(k1, { deployment: { runtimeMeasurements: { osImageHash: '' } } })]));
  rejects('candidate_cpu_measurement', [report(entry(k1))], session([verified(k1, { deployment: undefined })]));
  rejects('candidate_cpu_evidence', [report(entry(k1, { intel_quote: '', dstack_attestation: '' }))], session([verified(k1)]));
  enforceCompleteVerifiedSet({ model, rawReports: [report(entry(k1, { intel_quote: '', dstack_attestation: 'abcd' }))], session: session([verified(k1)]) });
  enforceCompleteVerifiedSet({ model, rawReports: [report(entry(k1, { intel_quote: undefined, dstack_attestation: 'ABCD' }))], session: session([verified(k1)]) });
  rejects('candidate_cpu_evidence', [report(entry(k1), entry(k2, { intel_quote: undefined, dstack_attestation: 'amd' }))], session([verified(k1), verified(k2)]));
  rejects('candidate_gpu_evidence', [report(entry(k1, { nvidia_payload: undefined }))], session([verified(k1)]));
});

test('gateway and candidate hardware policy stays mandatory', () => {
  rejects('candidate_policy', [report(entry(k1))], session([verified(k1, { gpuEvidence: 'failed' })]));
  rejects('candidate_policy', [report(entry(k1))], session([verified(k1, { tcbStatus: 'OutOfDate' })]));
  rejects('gateway_policy', [report(entry(k1))], { ...session([verified(k1)]), attestationResult: { gateway: { tlsBinding: { kind: 'none' }, tcbStatus: 'UpToDate' }, models: [verified(k1)] } });
  const Strict = withCompleteSetPolicy(InferenceClient);
  assert.throws(() => new Strict({}), { code: 'options' });
  const permissive = () => ({ verifiers: { tdxQuote: async () => ({}) }, policy: { acceptedTcbStatuses: ['OutOfDate'] } });
  const client = new Strict({ apiKey: 'sk-test', ohttp: false, e2eeVersion: 3, modelKeyMode: undefined, baseUrl: 'https://evil.test/',
    gatewayVerification: permissive(), modelVerification: permissive(), deploymentPolicy: {} });
  assert.equal(client.ohttpEnabled, true);
  assert.equal(client.e2eeVersion, 4);
  assert.equal(client.modelKeyMode, 'ephemeral');
  assert.deepEqual(client.gatewayOptions.gatewayVerification, POLICY_OPTIONS.gatewayVerification);
  assert.deepEqual(client.gatewayOptions.modelVerification, POLICY_OPTIONS.modelVerification);
  assert.equal(client.gatewayOptions.deploymentPolicy, undefined);
  assert.throws(() => { POLICY_OPTIONS.modelVerification.policy.gpuEvidence = 'optional'; }, TypeError);
  assert.throws(() => { POLICY_OPTIONS.gatewayVerification.policy.acceptedTcbStatuses.push('OutOfDate'); }, TypeError);
  assert.throws(() => { POLICY_OPTIONS.ohttp = false; }, TypeError);
});

test('report reads stop at the size limit', async () => {
  assert.equal((await readCapped(new Response('abcd'), 4)).toString(), 'abcd');
  await assert.rejects(readCapped(new Response('abcde'), 4), { code: 'report_too_large' });
  await assert.rejects(readCapped(new Response('a', { headers: { 'content-length': '5' } }), 4), { code: 'report_too_large' });
  for (const declared of [true, false]) {
    let cancelled = false;
    const body = new ReadableStream({ pull: (c) => c.enqueue(new Uint8Array(3)), cancel: () => { cancelled = true; } });
    const headers = declared ? { 'content-length': '9' } : {};
    await assert.rejects(readCapped(new Response(body, { headers }), 4), { code: 'report_too_large' });
    assert.equal(cancelled, true, declared ? 'declared' : 'streamed');
  }
});

// Drives the real RC1 Chat path (startVerification, E2EE v4 preparation, session transport) through the
// protected createGatewayFetch and createVerificationState hooks. Only evidence verification is synthetic.
function harness(reportBody, models, { selected = k1, age = 0, reportStatus = 200, prepare = async () => {}, reply = () => Response.json({ error: { message: 'synthetic' } }, { status: 500 }) } = {}) {
  const sends = [];
  const statuses = [];
  const requests = [];
  const bodies = [];
  const lookups = [];
  const verifications = [];
  const decoded = [];
  const gatewayFetches = [];
  class Controlled extends InferenceClient {
    createGatewayFetch() {
      return async (input) => {
        const url = String(input instanceof Request ? input.url : input);
        if (input instanceof Request) requests.push({ url, method: input.method, headers: Object.fromEntries(input.headers) });
        if (url.includes('/attestation/report')) return new Response(reportBody, { status: reportStatus, headers: { 'content-type': 'application/json' } });
        if ((input instanceof Request ? input.method : 'GET') === 'GET') {
          lookups.push(url);
          return Response.json({});
        }
        sends.push(url);
        if (input instanceof Request) bodies.push(await input.clone().text());
        return reply();
      };
    }
    async createVerificationState(m) {
      verifications.push(Date.now());
      const fetch = this.createGatewayFetch();
      gatewayFetches.push(fetch);
      const reportResponse = await fetch(new Request(`https://gateway.test/v1/attestation/report?model=${encodeURIComponent(m)}`));
      statuses.push(reportResponse.status);
      await reportResponse.json();
      decoded.push(m);
      // Stands in for RC1's asynchronous OHTTP encryption between admission and the relay POST.
      const send = async (input, init) => {
        const inner = new Request(input, init);
        await prepare();
        // Synthetic stand-in for OHTTP: forwards the inner body as the outer relay POST.
        return fetch(new Request("https://cloud-api.near.ai/ohttp", { method: "POST", headers: inner.headers, body: inner.body, duplex: "half" }));
      };
      return { ...session(models, selected, Date.now() - age), transport: { fetch: send }, verifyResponse: () => { throw new Error('unreachable'); } };
    }
  }
  const client = new (withCompleteSetPolicy(Controlled))({ apiKey: 'sk-test' });
  return { client, sends, requests, statuses, bodies, lookups, verifications, decoded, gatewayFetches };
}
const chat = (client) => client.chat.completions.create({ model, messages: [{ role: 'user', content: 'synthetic' }] });

test('RC1 Chat path sends nothing for a mixed candidate set', async () => {
  const { client, sends } = harness(report(entry(k1), entry(k2)), [verified(k1)]);
  // The OpenAI layer wraps the verification failure as a connection error with the policy error as cause.
  const policyCause = (error) => error.cause?.code === 'candidate_unverified';
  await assert.rejects(chat(client), policyCause);
  await assert.rejects(chat(client), policyCause);
  assert.deepEqual(sends, []);
});

test('evidence expiring during async preparation blocks the relay POST but not receipt lookups', async (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: 1_000_000 });
  const prepare = async () => t.mock.timers.tick(ATTESTATION_MAX_AGE_MS);
  const { client, sends, lookups, gatewayFetches } = harness(report(entry(k1)), [verified(k1)], { prepare });
  const causedBy = (error) => error?.code === 'evidence_expired' || (error?.cause !== undefined && causedBy(error.cause));
  await assert.rejects(chat(client), causedBy);
  assert.deepEqual(sends, []);
  await gatewayFetches[0](new Request('https://gateway.test/v1/signature/chatcmpl-synthetic?model=x'));
  assert.equal(lookups.length, 1);
});

test('future verifiedAt is refused before any send', async () => {
  const { client, sends } = harness(report(entry(k1)), [verified(k1)], { age: -1000 });
  await assert.rejects(chat(client), (error) => (error.cause ?? error).code === 'verified_at' || error.cause?.cause?.code === 'verified_at');
  assert.deepEqual(sends, []);
});

test('a clock moving backwards during preparation does not make evidence fresh', async (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: 1_000_000 });
  const prepare = async () => t.mock.timers.setTime(1_000_000 - 1);
  const { client, sends } = harness(report(entry(k1)), [verified(k1)], { prepare });
  const causedBy = (error) => error?.code === 'evidence_expired' || (error?.cause !== undefined && causedBy(error.cause));
  await assert.rejects(chat(client), causedBy);
  assert.deepEqual(sends, []);
});

test('unsupported evidence is refused before RC1 decodes the report', async () => {
  for (const bad of [entry(k1, { dstack_attestation: 'amd' }), entry(k1, { intel_quote: undefined }), { key_mode: 'ephemeral' }]) {
    const { client, sends, decoded } = harness(report(bad), [verified(k1)]);
    await assert.rejects(chat(client));
    assert.deepEqual(decoded, []);
    assert.deepEqual(sends, []);
  }
});

test('stale_model_key 409 sends once, never fails over, and reverifies on the next call', async () => {
  const reply = () => Response.json({ error: { code: 'stale_model_key', message: 'synthetic' } }, { status: 409 });
  const { client, sends, verifications } = harness(report(entry(k1), entry(k2)), [verified(k1), verified(k2)], { reply });
  await assert.rejects(chat(client));
  assert.equal(sends.length, 1);
  assert.equal(verifications.length, 1);
  await assert.rejects(chat(client));
  assert.equal(verifications.length, 2);
  assert.equal(sends.length, 2);
});

test('RC1 Chat path sends once for a complete set and never replays a failed send', async () => {
  const { client, sends } = harness(report(entry(k1), entry(k2)), [verified(k1), verified(k2)]);
  await assert.rejects(chat(client));
  assert.equal(sends.length, 1);
});

test('cached session is reused within its age and reverified after expiry', async (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: 1_000_000 });
  const { client, sends, verifications } = harness(report(entry(k1)), [verified(k1)]);
  await assert.rejects(chat(client));
  t.mock.timers.tick(ATTESTATION_MAX_AGE_MS - 1);
  await assert.rejects(chat(client));
  assert.equal(verifications.length, 1);
  t.mock.timers.tick(1);
  await assert.rejects(chat(client));
  assert.equal(verifications.length, 2);
  assert.equal(sends.length, 3);
});

test('evidence at or past its age limit never dispatches, even from a fresh lookup', async () => {
  const { client, sends } = harness(report(entry(k1)), [verified(k1)], { age: ATTESTATION_MAX_AGE_MS });
  const causedBy = (error) => error?.code === 'evidence_expired' || (error?.cause !== undefined && causedBy(error.cause));
  await assert.rejects(chat(client), causedBy);
  assert.deepEqual(sends, []);
});

test("real RC1 v4 Chat leaves only the encrypted envelope and no plaintext", async () => {
  const { client, sends, bodies } = harness(report(entry(k1)), [verified(k1)]);
  await assert.rejects(client.chat.completions.create({ model, messages: [{ role: "user", content: "PLAINTEXT-CANARY-7f3" }] }));
  assert.equal(sends.length, 1);
  assert.equal(bodies[0].includes("PLAINTEXT-CANARY-7f3"), false);
  assert.deepEqual(Object.keys(JSON.parse(bodies[0])).sort(), ["encrypted_request", "model", "stream"]);
});

test("envelope with a wrong destination, header or field is refused", async () => {
  const url = "https://cloud-api.near.ai/v1/chat/completions";
  const headers = { "x-encryption-version": "4", "x-key-mode": "ephemeral", "x-signing-algo": "ed25519", "x-model-pub-key": k1 };
  const body = { model, stream: false, encrypted_request: "ct" };
  const req = (u, h, b) => new Request(u, { method: "POST", headers: h, body: JSON.stringify(b) });
  await checkChatEnvelope(req(url, headers, body), model, k1);
  const cases = [
    ["envelope_destination", req("https://evil.test/v1/chat/completions", headers, body)],
    ["envelope_destination", req("http://cloud-api.near.ai/v1/chat/completions", headers, body)],
    ["envelope_headers", req(url, { ...headers, "x-model-pub-key": k2 }, body)],
    ["envelope_headers", req(url, { ...headers, "x-encryption-version": "3" }, body)],
    ["envelope_headers", req(url, { ...headers, "x-key-mode": "static" }, body)],
    ["envelope_body", req(url, headers, { ...body, stream: true })],
    ["envelope_body", req(url, headers, { ...body, model: "other" })],
    ["envelope_body", req(url, headers, { ...body, messages: [] })],
    ["envelope_body", req(url, headers, { model, stream: false })],
  ];
  for (const [code, r] of cases) await assert.rejects(checkChatEnvelope(r.clone(), model, k1), { code });
  const sent = [];
  const guarded = enforceCompleteVerifiedSet({ model, rawReports: [report(entry(k1))], session: { ...session([verified(k1)]), transport: { fetch: (r) => sent.push(r) } } });
  for (const [, r] of cases) await assert.rejects(guarded.transport.fetch(r));
  assert.deepEqual(sent, []);
});

test("outer gateway POSTs are limited to the same-origin /ohttp relay; receipt GETs still pass", async () => {
  const { client, sends, lookups, gatewayFetches } = harness(report(entry(k1)), [verified(k1)]);
  await assert.rejects(chat(client));
  assert.deepEqual(sends, ["https://cloud-api.near.ai/ohttp"]);
  const post = (u, method = "POST") => gatewayFetches[0](new Request(u, { method, body: "x" }));
  for (const u of ["https://cloud-api.near.ai/v1/chat/completions", "https://evil.test/ohttp", "http://cloud-api.near.ai/ohttp", "https://cloud-api.near.ai/ohttp/x", "https://cloud-api.near.ai/ohttp?r=1"]) {
    await assert.rejects(post(u), { code: "relay_destination" });
  }
  await assert.rejects(post("https://cloud-api.near.ai/ohttp", "PUT"), { code: "relay_destination" });
  assert.equal(sends.length, 1);
  await gatewayFetches[0](new Request("https://cloud-api.near.ai/v1/signature/chatcmpl-x?model=m"));
  assert.equal(lookups.length, 1);
});

test("model report error statuses reach RC1 unchanged and never admit a send", async () => {
  const hasCode = (code) => (error) => error?.code === code || (error?.cause !== undefined && hasCode(code)(error.cause));
  for (const status of [503, 401]) {
    const { client, sends, statuses } = harness(JSON.stringify({ error: { message: "synthetic" } }), [verified(k1)], { reportStatus: status });
    await assert.rejects(chat(client), hasCode("report_count"));
    assert.deepEqual(statuses, [status]);
    assert.deepEqual(sends, []);
  }
  for (const body of ["{", JSON.stringify({ model_attestations: "x" }), JSON.stringify({ model_attestations: [] })]) {
    const { client, sends, decoded } = harness(body, [verified(k1)]);
    await assert.rejects(chat(client), hasCode("report_malformed"));
    assert.deepEqual(decoded, []);
    assert.deepEqual(sends, []);
  }
});

test('the pinned model report GET keeps stock SDK credentials and a 400 never leads to a POST', async () => {
  const { client, requests, gatewayFetches } = harness(report(entry(k1)), [verified(k1)])
  await assert.rejects(chat(client))
  const creds = { authorization: 'Bearer synthetic', 'api-key': 'synthetic', 'x-api-key': 'synthetic', 'x-no-aliasing': 'true' }
  await gatewayFetches[0](new Request('https://cloud-api.near.ai/v1/attestation/report?model=' + encodeURIComponent(model), { headers: creds }))
  assert.deepEqual(requests.at(-1).headers, creds)
  const refused = harness(JSON.stringify({ error: { message: 'synthetic' } }), [verified(k1)], { reportStatus: 400 })
  await assert.rejects(chat(refused.client))
  assert.deepEqual(refused.statuses, [400])
  assert.deepEqual(refused.sends, [])
  assert.deepEqual(refused.requests.filter(r => r.method !== 'GET'), [])
})

test('exactly one authenticated runtime measurement per candidate: TDX OS image or dstack AMD SNP launch', () => {
  const snp = (m = 'ab'.repeat(48), extra = {}) => verified(k1, { deployment: { runtimeMeasurements: { snpLaunchMeasurement: m, ...extra } } })
  const dstackEntry = (key = k1) => entry(key, { intel_quote: '', dstack_attestation: 'abcd' })
  enforceCompleteVerifiedSet({ model, rawReports: [report(dstackEntry())], session: session([snp()]) })
  enforceCompleteVerifiedSet({ model, rawReports: [report(dstackEntry(), dstackEntry(k2))], session: session([snp(), verified(k2)]) })
  rejects('candidate_cpu_measurement', [report(entry(k1))], session([snp()]))
  rejects('candidate_cpu_measurement', [report(dstackEntry())], session([snp('ab'.repeat(47))]))
  rejects('candidate_cpu_measurement', [report(dstackEntry())], session([snp('zz'.repeat(48))]))
  rejects('candidate_cpu_measurement', [report(dstackEntry())], session([snp(undefined, { osImageHash: 'aa' })]))
  rejects('candidate_cpu_measurement', [report(dstackEntry())], session([snp('ab'.repeat(48), { osImageHash: 'aa' })]))
  rejects('candidate_cpu_measurement', [report(dstackEntry(), dstackEntry(k2))], session([verified(k1), verified(k2, { deployment: { runtimeMeasurements: { snpLaunchMeasurement: 'ab' } } })]))
  rejects('candidate_unverified', [report(dstackEntry(), dstackEntry(k2))], session([snp()]))
  rejects('candidate_policy', [report(dstackEntry())], session([{ ...snp(), gpuEvidence: 'failed' }]))
})
