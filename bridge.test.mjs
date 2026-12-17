import { test } from 'node:test'
import assert from 'node:assert/strict'
import { generateKeyPairSync, createHash } from 'node:crypto'
import { EventEmitter } from 'node:events'
import { Readable } from 'node:stream'
import { verifiedClient, bridge, runtimeSafe, createVerifier, defaultPort, watchStatus, statusEvent, gateOpens } from './bridge.mjs'
import { toVerifiedChat, replay } from './chat.mjs'

// Explicit offline test catalog; production discovers and proves models at startup.
const canonicalModels = Object.freeze(['deepseek-ai/DeepSeek-V4.1-Flash-1214-abliterated'])
const [target] = canonicalModels
// The regular 1214 model is no longer served.
const other = 'deepseek-ai/DeepSeek-V4.1-Flash-1214'
const localKey = 'ab'.repeat(32)
const digest = createHash('sha256').update(localKey).digest('hex')
const payload = {
  model: target, stream: true, messages: [{ role: 'user', content: 'prompt_sentinel' }],
  tools: [{ type: 'function', function: { name: 'mock_lookup', parameters: { type: 'object' } } }]
}
const sampleCall = { id: 'abc', type: 'function', function: { name: 'mock_lookup', arguments: '{"value":"result_sentinel"}' } }
const tick = () => new Promise(resolve => setImmediate(resolve))
const receiptError = (status, resource = 'completion_signature') => Object.assign(new Error('prompt_sentinel'),
  { name: 'ApiError', failure: { code: 'api.http_status', details: { resource, status } } })

function harness(timeoutMs, retry = { baseMs: 1, maxMs: 2 }, models = canonicalModels) {
  const calls = []
  const stats = { clears: 0, made: [] }
  const node = { signingPublicKey: 'test', gpuEvidence: 'verified', tcbStatus: 'UpToDate' }
  const gateway = { tlsBinding: { kind: 'attested' }, tcbStatus: 'UpToDate' }
  const proof = { id: 'chat-1', signatureKind: 'provider_tee', attestations: [node], signature: { signedText: target + ':request:response' } }
  const completion = { model: target, id: proof.id, created: 100, usage: { total_tokens: 10 },
    choices: [{ message: { role: 'assistant', content: 'result_sentinel' }, finish_reason: 'stop' }] }
  const client = {
    verify: async () => ({ gateway, models: [node] }),
    chat: { completions: { create: async body => { calls.push(body); return completion } } },
    verifyResponse: async () => proof,
    clearResponseCache() { stats.clears++ }
  }
  const server = bridge(name => { stats.made.push(name); return client }, digest, { timeoutMs, retry, models })
  return { calls, node, gateway, completion, proof, client, stats, server, send: requester(server) }
}

function requester(server, port = defaultPort) {
  return (body = payload, path = '/v1/chat/completions', headers = {}, method = 'POST') => {
    const request = Object.assign(Readable.from([Buffer.from(JSON.stringify(body))]), {
      method, url: path,
      headers: { host: '127.0.0.1:' + port, 'content-type': 'application/json', authorization: 'Bearer ' + localKey, ...headers }
    })
    const response = Object.assign(new EventEmitter(), {
      status: 200, headers: {}, setHeader(key, value) { this.headers[key] = value },
      writeHead(status, headers = {}) { this.status = status; Object.assign(this.headers, headers) }
    })
    return new Promise(resolve => {
      response.end = (text, done) => { resolve({ status: response.status, text, headers: response.headers }); done?.() }
      server.emit('request', request, response)
    })
  }
}

test('SDK v4 exposes only routing data and rejects a substituted plaintext response', async () => {
  const { publicKey } = generateKeyPairSync('ed25519')
  const recipient = publicKey.export({ format: 'der', type: 'spki' }).subarray(-32).toString('hex')
  const client = verifiedClient('ephemeral-test-only')
  assert.equal(client.getBaseUrl(), 'https://cloud-api.near.ai/v1/')
  let wire
  client.createVerificationState = async () => ({
    modelKey: { signingAlgo: 'ed25519', publicKey: recipient },
    transport: { fetch: async request => {
      wire = { headers: request.headers, text: await request.text() }
      return Response.json({ id: 'fake', model: target, choices: [] })
    } }
  })
  const request = { ...toVerifiedChat(payload, canonicalModels), cache_salt: 'salt_sentinel' }
  await assert.rejects(client.chat.completions.create(request, { maxRetries: 0 }))
  assert.equal(wire.headers.get('x-encryption-version'), '4')
  assert.equal(wire.headers.get('x-model-pub-key'), recipient)
  assert.deepEqual(Object.keys(JSON.parse(wire.text)).sort(), ['encrypted_request', 'model', 'stream'])
  assert.doesNotMatch(wire.text, /prompt_sentinel|mock_lookup|salt_sentinel/)
})

test('local access, model, route and port are restricted before inference', async () => {
  const h = harness()
  for (const header of [{ authorization: '' }, { authorization: 'Bearer ' + '0'.repeat(64) },
    { host: 'example.org' }, { host: '127.0.0.1:19347' }, { origin: 'null' }])
    assert.equal((await h.send(payload, undefined, header)).status, 403)
  const list = await h.send(payload, '/v1/models', {}, 'GET')
  assert.deepEqual(JSON.parse(list.text).data.map(r => r.id), canonicalModels)
  for (const endpoint of ['/v1/responses', '/v1/chat/completions?x=1', '/v1/messages'])
    assert.equal((await h.send(payload, endpoint)).status, 404)
  assert.equal((await h.send(payload, undefined, { 'content-type': 'text/plain' })).status, 415)
  for (const bad of [{ ...payload, model: 'deepseek-ai/DeepSeek-V4.1-Flash-1017-abliterated' }, { ...payload, cache_salt: 'x' },
    { model: target, input: 'hi' }, { ...payload, tools: [{ type: 'web_search' }] }])
    assert.equal((await h.send(bad)).status, 400)
  assert.equal(h.calls.length, 0)
  for (const port of [19347, 19348, 80, 70000, 1.5]) assert.throws(() => bridge(() => h.client, digest, { port, models: canonicalModels }))
  const narrow = harness(undefined, undefined, [other, 'deepseek-ai/other'])
  assert.deepEqual(JSON.parse((await narrow.send(payload, '/v1/models', {}, 'GET')).text).data.map(r => r.id), [other, 'deepseek-ai/other'])
  assert.equal((await narrow.send(payload)).status, 400)
})

test('invalid attestation blocks upstream submission', async () => {
  for (const change of [h => { h.gateway.tlsBinding.kind = 'none' },
    h => { h.gateway.tcbStatus = 'OutOfDate' }, h => { h.node.gpuEvidence = 'not_provided' },
    h => { h.node.tcbStatus = 'Revoked' }, h => { h.node.signingPublicKey = undefined }]) {
    const h = harness()
    change(h)
    assert.equal((await h.send()).status, 422)
    assert.equal(h.calls.length, 0)
  }
})

test('no assistant text or tool data released before the matching model signature', async () => {
  for (const change of [h => { h.proof.signatureKind = 'gateway' },
    h => { h.proof.id = 'wrong' }, h => { h.proof.signature.signedText = 'wrong' },
    h => { h.proof.signature.signedText = other + ':request:response' },
    h => { h.proof.attestations = [] }, h => { h.completion.model = other },
    h => { h.client.verifyResponse = async () => { throw new Error('prompt_sentinel') } },
    h => { h.completion.choices[0].message.tool_calls = [{ ...sampleCall, function: { ...sampleCall.function, name: 'web_search' } }] },
    h => { h.completion.choices[0].finish_reason = 'content_filter' },
    h => { h.completion.choices[0] = { finish_reason: 'tool_calls', message: { role: 'assistant', content: null, tool_calls: [{ ...sampleCall, id: '' }] } } },
    h => { h.completion.choices[0] = { finish_reason: 'tool_calls', message: { role: 'assistant', content: null, tool_calls: [sampleCall, sampleCall] } } },
    h => { h.completion.choices[0] = { finish_reason: 'tool_calls', message: { role: 'assistant', content: null, tool_calls: [{ ...sampleCall, function: { name: 'mock_lookup', arguments: 'result_sentinel{' } }] } } },
    h => { h.completion.choices[0] = { finish_reason: 'tool_calls', message: { role: 'assistant', content: null, tool_calls: [{ ...sampleCall, function: { name: 'mock_lookup', arguments: '["result_sentinel"]' } }] } } },
    h => { h.completion.choices[0] = { finish_reason: 'tool_calls', message: { role: 'assistant', content: 'result_sentinel', tool_calls: [] } } },
    h => { h.completion.choices[0] = { finish_reason: 'stop', message: { role: 'assistant', content: null, tool_calls: [sampleCall] } } },
    h => { h.completion.choices[0] = { finish_reason: 'stop', message: { role: 'assistant', content: '' } } },
    h => { h.completion.choices[0] = { finish_reason: 'stop', message: { role: 'assistant', content: null } } },
    h => { h.completion.choices[0] = { finish_reason: 'length', message: { role: 'assistant', content: null, tool_calls: [sampleCall] } } }
  ]) {
    const h = harness()
    change(h)
    const r = await h.send()
    assert.equal(r.status, 422)
    assert.equal(r.headers['x-should-retry'], 'false')
    assert.equal(r.headers['x-nearai-verified'], undefined)
    assert.equal(r.headers['cache-control'], 'no-store')
    assert.equal(JSON.parse(r.text).error.retryable, false)
    assert.doesNotMatch(r.text, /sentinel|data:|choices/)
    assert.equal(h.calls.length, 1)
  }
  const h = harness()
  const pending = Promise.withResolvers()
  h.client.verifyResponse = () => pending.promise
  let released = false
  const result = h.send().then(r => { released = true; return r })
  await tick()
  assert.equal(released, false)
  pending.resolve(h.proof)
  assert.equal((await result).status, 200)
})

test('verified replies replay as Chat JSON or SSE ending in [DONE], one non-streaming send each', async () => {
  const h = harness()
  h.completion.choices[0] = { message: { role: 'assistant', content: null, tool_calls: [sampleCall], reasoning_content: 'why' }, finish_reason: 'tool_calls' }
  const r = await h.send({ ...payload, stream_options: { include_usage: true } })
  assert.equal(r.status, 200)
  assert.equal(r.headers['content-type'], 'text/event-stream')
  assert.ok(r.text.endsWith('data: [DONE]\n\n'))
  const rows = r.text.trim().split('\n\n').slice(0, -1).map(row => JSON.parse(row.slice(6)))
  assert.deepEqual(rows[0].choices[0].delta.tool_calls[0], { index: 0, ...sampleCall })
  assert.equal(rows[0].choices[0].delta.reasoning_content, 'why')
  assert.deepEqual(rows.at(-1).usage, { total_tokens: 10 })
  const plain = JSON.parse((await h.send({ ...payload, stream: false })).text)
  assert.deepEqual(plain.choices[0].message.tool_calls, [sampleCall])
  assert.equal(h.calls.length, 2)
  h.calls.forEach(c => { assert.equal(c.stream, false); assert.match(c.cache_salt, /^[A-Za-z0-9_-]{43}$/) })
  assert.notEqual(h.calls[0].cache_salt, h.calls[1].cache_salt)
  const h2 = harness()
  h2.completion.choices[0].finish_reason = 'length'
  assert.equal(JSON.parse((await h2.send({ ...payload, stream: false })).text).choices[0].finish_reason, 'length')
})

test('tool choice is enforced on signed output', async () => {
  for (const [choice, calls, ok] of [['none', [sampleCall], false], ['required', [], false],
    [{ type: 'function', function: { name: 'mock_lookup' } }, [sampleCall], true]]) {
    const h = harness()
    h.completion.choices[0] = { message: { role: 'assistant', content: calls.length ? null : 'x', tool_calls: calls }, finish_reason: calls.length ? 'tool_calls' : 'stop' }
    assert.equal((await h.send({ ...payload, tool_choice: choice })).status, ok ? 200 : 422)
  }
  const h = harness()
  h.completion.choices[0] = { message: { role: 'assistant', content: null, tool_calls: [sampleCall, { ...sampleCall, id: 'def' }] }, finish_reason: 'tool_calls' }
  assert.equal((await h.send({ ...payload, parallel_tool_calls: false })).status, 422)
})

test('four simultaneous requests share one client per model, keep their own receipts and a fifth is refused', async () => {
  for (const order of [ids => ids, ids => ids.toReversed()]) {
    const h = harness()
    const gates = new Map()
    let sends = 0
    h.client.chat.completions.create = async body => {
      const id = 'chat-' + sends++
      gates.set(id, Promise.withResolvers())
      return { model: target, id, created: 1, usage: {}, choices: [{ message: { role: 'assistant', content: 'echo:' + body.messages.at(-1).content }, finish_reason: 'stop' }] }
    }
    h.client.verifyResponse = async id => { await gates.get(id).promise; return { ...h.proof, id } }
    let settled = 0
    const results = Array.from({ length: 4 }, (_, i) =>
      h.send({ ...payload, stream: false, messages: [{ role: 'user', content: 'prompt-' + i }] }).then(r => { settled++; return r }))
    const deadline = Date.now() + 2000
    while (gates.size < 4 && Date.now() < deadline) await tick()
    assert.equal((await h.send({ ...payload, stream: false })).status, 503)
    assert.equal(sends, 4)
    const ids = order([...gates.keys()])
    for (const id of ids.slice(0, -1)) gates.get(id).resolve()
    for (let i = 0; i < 5; i++) await tick()
    assert.equal(settled, 3)
    assert.equal(h.stats.clears, 0)
    gates.get(ids.at(-1)).resolve()
    const responses = await Promise.all(results)
    responses.forEach((r, i) => assert.equal(JSON.parse(r.text).choices[0].message.content, 'echo:prompt-' + i))
    assert.deepEqual(h.stats.made, [target])
    assert.equal(h.stats.clears, 1)
  }
})

test('a duplicate completion ID is refused and retires the client', async () => {
  const h = harness()
  const pending = Promise.withResolvers()
  h.client.verifyResponse = async () => { await pending.promise; return h.proof }
  const first = h.send({ ...payload, stream: false })
  while (h.calls.length < 1) await tick()
  const second = await h.send({ ...payload, stream: false })
  assert.equal(second.status, 422)
  assert.equal(h.stats.clears, 0)
  pending.resolve()
  assert.equal((await first).status, 200)
  assert.equal(h.stats.clears, 1)
  assert.equal((await h.send({ ...payload, stream: false })).status, 200)
  assert.equal(h.stats.made.length, 2)
})

test('overload, 409 and ambiguous failures after a send are never resent and answer 422', async () => {
  for (const error of [Object.assign(new Error('prompt_sentinel'), { status: 429, headers: { 'retry-after': '7' } }),
    Object.assign(new Error('prompt_sentinel'), { status: 503 }), Object.assign(new Error('prompt_sentinel'), { status: 409 }),
    Object.assign(new Error('prompt_sentinel'), { name: 'ApiError', failure: { code: 'api.transport_failed', details: { reason: 'request' } } })]) {
    const h = harness()
    h.client.chat.completions.create = async body => { h.calls.push(body); throw error }
    const r = await h.send()
    assert.equal(r.status, 422)
    assert.equal(r.headers['x-should-retry'], 'false')
    assert.equal(r.headers['retry-after'], undefined)
    assert.doesNotMatch(r.text, /sentinel/)
    assert.equal(h.calls.length, 1)
  }
  const h = harness()
  let verifies = 0
  h.client.verify = async () => { verifies++; throw receiptError(503, 'model_attestation') }
  const r = await h.send()
  assert.equal(r.status, 503)
  assert.equal(r.headers['x-should-retry'], undefined)
  assert.equal(verifies, 1)
  assert.equal(h.calls.length, 0)
})

test('a pending receipt is retried only as a lookup on the same client and completion', async () => {
  const h = harness()
  const seen = []
  h.client.verifyResponse = async id => { seen.push(id); if (seen.length < 3) throw receiptError(seen.length === 1 ? 404 : 503); return h.proof }
  assert.equal((await h.send({ ...payload, stream: false })).status, 200)
  assert.deepEqual(seen, ['chat-1', 'chat-1', 'chat-1'])
  assert.equal(h.calls.length, 1)
  for (const [error, lookups] of [[receiptError(503), 3], [receiptError(503, 'model_attestation'), 1],
    [Object.assign(new Error('prompt_sentinel'), { name: 'VerificationError', status: 503 }), 1]]) {
    const g = harness()
    let count = 0
    g.client.verifyResponse = async () => { count++; throw error }
    const x = await g.send()
    assert.equal(x.status, 422)
    assert.doesNotMatch(x.text, /sentinel|choices/)
    assert.equal(count, lookups)
    assert.equal(g.calls.length, 1)
  }
})

test('cancelled work keeps its admission slot and receipt records until it settles', async () => {
  const h = harness(30)
  const pending = Promise.withResolvers()
  const verify = h.client.verify
  h.client.verify = () => pending.promise
  const guard = setTimeout(() => {}, 1000)
  try {
    const cancelled = await Promise.all(Array.from({ length: 4 }, () => h.send()))
    cancelled.forEach(r => assert.equal(r.status, 422))
    assert.equal((await h.send()).status, 503)
    assert.equal(h.stats.clears, 0)
    h.client.verify = verify
    pending.resolve(await verify())
    for (let i = 0; i < 10; i++) await tick()
    assert.equal(h.calls.length, 0)
    assert.equal((await h.send({ ...payload, stream: false })).status, 200)
  } finally {
    clearTimeout(guard)
  }
})

test('receipt lookups stop when the request is cancelled during backoff', async () => {
  const h = harness(30, { baseMs: 60, maxMs: 60 })
  let count = 0
  h.client.verifyResponse = async () => { count++; throw receiptError(503) }
  assert.equal((await h.send()).status, 422)
  await new Promise(resolve => setTimeout(resolve, 100))
  assert.equal(count, 1)
  assert.equal(h.calls.length, 1)
})

test('unsafe runtime flags and untested runtimes are refused before credentials are read', () => {
  const ok = { execArgv: [], env: { PATH: '/bin' }, versions: process.versions }
  assert.equal(runtimeSafe(ok), true)
  for (const bad of [{ ...ok, execArgv: ['--require=x'] }, { ...ok, env: { NODE_OPTIONS: '--import x' } },
    { ...ok, env: { NODE_EXTRA_CA_CERTS: 'x' } }, { ...ok, env: { NODE_TLS_REJECT_UNAUTHORIZED: '0' } },
    { ...ok, env: { OPENSSL_CONF: 'x' } }, { ...ok, env: { SSL_CERT_FILE: 'x' } },
    { ...ok, versions: { ...process.versions, node: '0.0.0' } }, { ...ok, versions: { ...process.versions, openssl: '0' } }])
    assert.equal(runtimeSafe(bad), false)
})

test('the verifier accepts only canonical models and keeps one client per model', async () => {
  const made = []
  const h = harness()
  const verify = createVerifier(name => { made.push(name); return h.client }, { baseMs: 1, maxMs: 2 }, canonicalModels)
  const messages = [{ role: 'user', content: 'hi' }]
  for (const bad of ['deepseek-ai/DeepSeek-V4.1-Flash-1017', 'DeepSeek-V4.1-Flash-1214', 'other', undefined])
    await assert.rejects(verify({ model: bad, messages }, AbortSignal.timeout(1000)))
  await assert.rejects(verify({ model: target, messages, cache_salt: 'x' }, AbortSignal.timeout(1000)))
  assert.equal(h.calls.length, 0)
  await verify({ model: target, messages }, AbortSignal.timeout(1000))
  await assert.rejects(verify({ model: other, messages }, AbortSignal.timeout(1000)))
  assert.deepEqual(made, [target])
})

test('Chat validation refuses unknown inputs, remote content, unmatched tools and bad limits', () => {
  const user = { role: 'user', content: 'hi' }
  const call = { id: 'call_1', type: 'function', function: { name: 'lookup', arguments: '{}' } }
  const ok = toVerifiedChat({ model: target, messages: [user, { role: 'assistant', content: null, tool_calls: [call] },
    { role: 'tool', tool_call_id: 'call_1', content: 'r' }], max_completion_tokens: 10 }, canonicalModels)
  assert.equal(ok.max_tokens, 10)
  for (const bad of [
    { model: target, messages: [] }, { model: target, messages: [user], previous_response_id: 'r' },
    { model: target, messages: [{ role: 'user', content: [{ type: 'image_url', image_url: { url: 'https://x' } }] }] },
    { model: target, messages: [{ role: 'developer', content: 'x' }] },
    { model: target, messages: [user, { role: 'tool', tool_call_id: 'nope', content: 'r' }] },
    { model: target, messages: [user, { role: 'assistant', content: null, tool_calls: [call] }, user] },
    { model: target, messages: [user, { role: 'assistant', content: 'a' }] },
    { model: target, messages: [user], tools: [{ type: 'function', function: { name: 'x', parameters: 'bad' } }] },
    { model: target, messages: [user], tool_choice: { type: 'function', function: { name: 'lookup' } } },
    { model: target, messages: [user], max_tokens: 0 }, { model: target, messages: [user], max_tokens: 1e9 },
    { model: target, messages: [user], stream_options: { include_usage: true } }
  ]) assert.throws(() => toVerifiedChat(bad, canonicalModels))
  const result = { id: 'c1', created: 1, model: target, usage: { total_tokens: 3, secret: 'x' }, extra: 'x',
    choices: [{ finish_reason: 'stop', message: { role: 'assistant', content: 'a', other: 'x' } }] }
  const json = JSON.parse(replay(result, false))
  assert.deepEqual(json.choices[0].message, { role: 'assistant', content: 'a' })
  assert.deepEqual(json.usage, { total_tokens: 3 })
  assert.equal(json.extra, undefined)
})

test('bare canonical names resolve to full IDs, 1017 stays refused and catalog metadata is listed', async () => {
  const h = harness(undefined, undefined, [{ id: target, object: 'model', owned_by: 'nearai', context_length: 1048576 }, other])
  const list = JSON.parse((await h.send(payload, '/v1/models', {}, 'GET')).text).data
  assert.deepEqual(list, [{ id: target, object: 'model', owned_by: 'nearai', context_length: 1048576 }, { id: other, object: 'model', owned_by: 'nearai' }])
  assert.equal((await h.send({ ...payload, stream: false, model: 'DeepSeek-V4.1-Flash-1214-abliterated' })).status, 200)
  assert.equal(h.calls[0].model, target)
  for (const model of ['DeepSeek-V4.1-Flash-1017-abliterated', 'deepseek-ai/DeepSeek-V4.1-Flash-1017-abliterated', 'deepseek-ai/DeepSeek-V4.1-Flash'])
    assert.equal((await h.send({ ...payload, model })).status, 400)
  assert.equal(h.calls.length, 1)
})

test('a reasoning-only answer is preserved', async () => {
  const h = harness()
  h.completion.choices[0] = { finish_reason: 'stop', message: { role: 'assistant', content: null, reasoning_content: 'why' } }
  const r = await h.send({ ...payload, stream: false })
  assert.equal(r.status, 200)
  assert.deepEqual(JSON.parse(r.text).choices[0].message, { role: 'assistant', content: null, reasoning_content: 'why' })
})

test('verification failures are never retried and leave no success headers', async () => {
  const h = harness()
  let verifies = 0
  h.client.verify = async () => { verifies++; throw Object.assign(new Error('attestation'), { name: 'VerificationError', failure: { code: 'tdx.tcb_status' } }) }
  const r = await h.send()
  assert.equal(r.status, 422)
  assert.equal(r.headers['x-nearai-verified'], undefined)
  assert.equal(r.headers['x-should-retry'], undefined)
  assert.equal(verifies, 1)
  assert.equal(h.calls.length, 0)
})

test('a stalled verification fails closed and the expired request never sends', async () => {
  const h = harness(40)
  const pending = Promise.withResolvers()
  const verify = h.client.verify
  h.client.verify = () => pending.promise
  const guard = setTimeout(() => {}, 1000)
  try {
    const r = await h.send()
    assert.equal(r.status, 422)
    assert.equal(r.headers['x-nearai-verified'], undefined)
    pending.resolve(await verify())
    for (let i = 0; i < 10; i++) await tick()
    assert.equal(h.calls.length, 0)
  } finally {
    clearTimeout(guard)
  }
})

test('requests with malformed tool call history are refused', () => {
  const user = { role: 'user', content: 'hi' }
  for (const args of ['not json', '[1]', 'null', '1'])
    assert.throws(() => toVerifiedChat({ model: target, messages: [user, { role: 'assistant', content: null, tool_calls: [{ ...sampleCall, function: { name: 'mock_lookup', arguments: args } }] },
      { role: 'tool', tool_call_id: 'abc', content: 'r' }] }, canonicalModels))
  assert.throws(() => toVerifiedChat({ model: target, messages: [user, { role: 'assistant', content: null, tool_calls: [sampleCall, sampleCall] },
    { role: 'tool', tool_call_id: 'abc', content: 'r' }] }, canonicalModels))
})

function subscribe(server, headers = {}) {
  const events = []
  const request = Object.assign(Readable.from([]), { method: 'GET', url: '/v1/status',
    headers: { host: '127.0.0.1:' + defaultPort, authorization: 'Bearer ' + localKey, ...headers } })
  const response = Object.assign(new EventEmitter(), { status: 200, headers: {}, writableLength: 0, destroyed: false,
    setHeader(key, value) { this.headers[key] = value }, writeHead(status, h = {}) { this.status = status; Object.assign(this.headers, h) },
    flushHeaders() { this.flushed = true }, write(chunk) { events.push(JSON.parse(chunk.slice(6))); return true }, end() { this.ended = true }, destroy() { this.destroyed = true } })
  server.emit('request', request, response)
  return { events, response, close: () => response.emit('close') }
}
const fullStages = ['checking', 'sdk_submitted', 'receipt_pending', 'verified', 'delivered']

test('the status stream reports each dispatch with a random ID and no content', async () => {
  const h = harness()
  assert.equal(subscribe(h.server, { authorization: '' }).response.status, 403)
  assert.equal(subscribe(h.server, { authorization: 'Bearer ' + '0'.repeat(64) }).response.status, 403)
  assert.equal(subscribe(h.server, { host: 'example.org' }).response.status, 403)
  const watcher = subscribe(h.server)
  assert.equal(watcher.response.headers['content-type'], 'text/event-stream')
  const r = await h.send({ ...payload, stream: false }, undefined, { 'x-nearai-dispatch': 'f'.repeat(32), 'x-request-id': 'forged' })
  assert.equal(r.status, 200)
  assert.deepEqual(watcher.events.map(e => e.stage), fullStages)
  const id = watcher.events[0].dispatch
  assert.match(id, /^[0-9a-f]{32}$/)
  assert.notEqual(id, 'f'.repeat(32))
  assert.ok(watcher.events.every(e => e.dispatch === id))
  assert.deepEqual(watcher.events[3].checks, { cpu: 'unknown', gpu: 'verified', receipt: 'verified', tlsGroup: 'unknown', attestation: 'unknown' })
  assert.deepEqual(watcher.events[3].policy, { e2ee: 'v4', modelKeyMode: 'ephemeral', ohttp: true })
  assert.ok(watcher.events.slice(0, 3).every(e => e.checks === undefined))
  const text = JSON.stringify(watcher.events)
  assert.doesNotMatch(text, /sentinel|DeepSeek|forged|chat-1|Bearer|salt/)
  assert.ok(!text.includes(localKey))
  watcher.close()
  await h.send({ ...payload, stream: false })
  assert.equal(watcher.events.length, 5)
  assert.equal((await h.send({ ...payload, stream: false })).status, 200)
})

test('failed and refused dispatches never report verified', async () => {
  const h = harness()
  h.proof.signatureKind = 'gateway'
  const w = subscribe(h.server)
  assert.equal((await h.send()).status, 422)
  assert.deepEqual(w.events.map(e => e.stage), ['checking', 'sdk_submitted', 'receipt_pending', 'failed'])
  const g = harness()
  g.node.gpuEvidence = 'not_provided'
  const v = subscribe(g.server)
  assert.equal((await g.send()).status, 422)
  assert.deepEqual(v.events.map(e => e.stage), ['checking', 'failed'])
  assert.equal((await g.send({ ...payload, model: 'other' })).status, 400)
  assert.equal(v.events.length, 2)
  const s = harness(30)
  const pending = Promise.withResolvers()
  const verify = s.client.verify
  s.client.verify = () => pending.promise
  const x = subscribe(s.server)
  const guard = setTimeout(() => {}, 1000)
  try {
    assert.equal((await s.send()).status, 422)
    pending.resolve(await verify())
    for (let i = 0; i < 10; i++) await tick()
    assert.deepEqual(x.events.map(e => e.stage), ['checking', 'failed'])
  } finally {
    clearTimeout(guard)
  }
})

test('simultaneous dispatches get distinct IDs and their own ordered stages', async () => {
  const h = harness()
  const w = subscribe(h.server)
  let n = 0
  h.client.chat.completions.create = async body => { h.calls.push(body); n++; return { ...h.completion, id: 'chat-' + n } }
  h.client.verifyResponse = async id => ({ ...h.proof, id })
  const results = await Promise.all([h.send({ ...payload, stream: false }), h.send({ ...payload, stream: false })])
  results.forEach(r => assert.equal(r.status, 200))
  const ids = [...new Set(w.events.map(e => e.dispatch))]
  assert.equal(ids.length, 2)
  for (const id of ids) assert.deepEqual(w.events.filter(e => e.dispatch === id).map(e => e.stage), fullStages)
})

test('status observers are bounded, dropped when slow and never delay verification', async () => {
  const h = harness()
  const watchers = Array.from({ length: 4 }, () => subscribe(h.server))
  assert.ok(watchers.every(w => w.response.status === 200))
  assert.equal(subscribe(h.server).response.status, 503)
  watchers[0].response.writableLength = 1e6
  assert.equal((await h.send({ ...payload, stream: false })).status, 200)
  assert.equal(watchers[0].response.destroyed, true)
  assert.equal(watchers[0].events.length, 0)
  assert.equal(watchers[1].events.length, 5)
  watchers[1].close()
  assert.equal(subscribe(h.server).response.status, 200)
  assert.equal(subscribe(h.server).response.status, 200)
  assert.equal(subscribe(h.server).response.status, 503)
})

test('CPU type comes only from the verified proof attestations', async () => {
  const intel = { deployment: { runtimeMeasurements: { osImageHash: 'x' } } }, amd = { deployment: { runtimeMeasurements: { snpLaunchMeasurement: 'y' } } }
  for (const [attestations, cpu] of [[[intel], 'intel-tdx'], [[amd, amd], 'amd-sev-snp'], [[intel, amd], 'unknown'], [[{}], 'unknown'], [[{ osImageHash: 'x' }], 'unknown']]) {
    const h = harness()
    h.proof.attestations = attestations
    const w = subscribe(h.server)
    assert.equal((await h.send({ ...payload, stream: false })).status, 200)
    assert.equal(w.events.find(e => e.stage === 'verified').checks.cpu, cpu)
  }
})

test('a timed out response never reports verified even if its proof arrives later', async () => {
  const h = harness(30)
  const pending = Promise.withResolvers()
  h.client.verifyResponse = () => pending.promise
  const w = subscribe(h.server)
  const guard = setTimeout(() => {}, 1000)
  try {
    assert.equal((await h.send()).status, 422)
    pending.resolve(h.proof)
    for (let i = 0; i < 10; i++) await tick()
    assert.deepEqual(w.events.map(e => e.stage), ['checking', 'sdk_submitted', 'receipt_pending', 'failed'])
  } finally {
    clearTimeout(guard)
  }
})

import { createServer as createPlainServer } from 'node:http'
import { createHmac } from 'node:crypto'

test('status events follow a fixed schema and only expected values are copied', () => {
  const id = 'a'.repeat(32)
  const checks = { cpu: 'intel-tdx', gpu: 'verified', receipt: 'verified', tlsGroup: 'unknown', attestation: 'unknown' }
  const policy = { e2ee: 'v4', modelKeyMode: 'ephemeral', ohttp: true }
  assert.deepEqual(statusEvent({ dispatch: id, stage: 'checking' }), { dispatch: id, stage: 'checking' })
  assert.deepEqual(statusEvent({ dispatch: id, stage: 'verified', checks, policy }), { dispatch: id, stage: 'verified', checks, policy })
  for (const bad of [{ dispatch: 'forged', stage: 'checking' }, { dispatch: id, stage: 'invented' }, { dispatch: id, stage: 'checking', note: 'x' },
    { dispatch: id, stage: 'verified' }, { dispatch: id, stage: 'verified', checks: { ...checks, cpu: 'trusted' }, policy },
    { dispatch: id, stage: 'verified', checks: { ...checks, extra: 'x' }, policy }, { dispatch: id, stage: 'verified', checks, policy: { ...policy, ohttp: 'yes' } }, null, []])
    assert.equal(statusEvent(bad), undefined)
})

test('the status reader proves the listener on the same connection before sending the bearer', async () => {
  const h = harness()
  const port = 28197
  const server = bridge(() => h.client, digest, { port, models: canonicalModels, retry: { baseMs: 1, maxMs: 2 } })
  await new Promise(resolve => server.listen(port, '127.0.0.1', resolve))
  try {
    const controller = new AbortController()
    const events = []
    const ready = Promise.withResolvers()
    const reading = (async () => {
      for await (const e of watchStatus({ bearer: localKey, port, signal: controller.signal, onReady: ready.resolve })) {
        events.push(e)
        if (e.stage === 'delivered') controller.abort()
      }
    })().catch(() => {})
    await within(ready.promise, 2000)
    assert.equal((await requester(server, port)({ ...payload, stream: false })).status, 200)
    await reading
    assert.deepEqual(events.map(e => e.stage), fullStages)
    assert.equal(events[3].policy.e2ee, 'v4')
  } finally {
    server.closeAllConnections()
    await new Promise(resolve => server.close(resolve))
  }
  for (const mode of ['wrong-proof', 'no-proof', 'valid-proof-then-close', 'status-200']) {
    let connections = 0
    const seen = []
    const fake = createPlainServer((req, res) => {
      seen.push(req.headers.authorization)
      const key = mode === 'wrong-proof' ? Buffer.alloc(32) : Buffer.from(digest, 'hex')
      const headers = mode === 'no-proof' ? {} : { 'x-ocx-nearai-proof': createHmac('sha256', key).update(req.headers['x-ocx-nearai-challenge'] ?? '').digest('base64url') }
      if (mode === 'valid-proof-then-close') headers.connection = 'close'
      res.writeHead(mode === 'status-200' ? 200 : 403, headers)
      res.end()
    })
    fake.on('connection', () => connections++)
    await new Promise(resolve => fake.listen(28198, '127.0.0.1', resolve))
    try {
      await assert.rejects(async () => { for await (const e of watchStatus({ bearer: localKey, port: 28198 })) void e })
      assert.ok(seen.length >= 1)
      assert.ok(seen.every(a => a === undefined), mode)
      assert.equal(connections, 1, mode)
    } finally {
      fake.closeAllConnections()
      await new Promise(resolve => fake.close(resolve))
    }
  }
})

test('before the supervisor gate opens only the HMAC challenge is answered', async () => {
  const h = harness()
  const gate = Promise.withResolvers()
  const server = bridge(() => h.client, digest, { models: canonicalModels, gate: gate.promise, retry: { baseMs: 1, maxMs: 2 } })
  const send = requester(server)
  assert.equal((await send({ ...payload, stream: false })).status, 503)
  assert.equal((await send(payload, '/v1/models', {}, 'GET')).status, 503)
  assert.equal(h.calls.length, 0)
  const challenge = await send(payload, '/v1/models', { authorization: undefined, 'x-ocx-nearai-challenge': 'c'.repeat(43) }, 'GET')
  assert.equal(challenge.status, 403)
  assert.ok(challenge.headers['x-ocx-nearai-proof'])
  gate.resolve()
  await tick()
  assert.equal((await send({ ...payload, stream: false })).status, 200)
  assert.equal(h.calls.length, 1)
  const closed = Promise.withResolvers()
  const shut = requester(bridge(() => h.client, digest, { models: canonicalModels, gate: closed.promise }))
  closed.reject(new Error('gate'))
  await tick()
  assert.equal((await shut({ ...payload, stream: false })).status, 503)
})

test('the gate opens only on the exact byte 0x31', () => {
  assert.equal(gateOpens(Buffer.from('1')), true)
  for (const bytes of [Buffer.from([0xb1]), Buffer.from('11'), Buffer.alloc(0), Buffer.from('0'), Buffer.from([0x31, 0x0a])]) assert.equal(gateOpens(bytes), false)
})

test('a listener that holds the connection without answering gets no credential', async () => {
  const seen = []
  const fake = createPlainServer(req => { seen.push(req.headers.authorization) })
  await new Promise(resolve => fake.listen(28196, '127.0.0.1', resolve))
  try {
    const started = Date.now()
    await assert.rejects(async () => { for await (const e of watchStatus({ bearer: localKey, port: 28196, setupMs: 100 })) void e })
    assert.ok(Date.now() - started < 2000)
    assert.ok(seen.every(a => a === undefined))
  } finally {
    fake.closeAllConnections()
    await new Promise(resolve => fake.close(resolve))
  }
})

async function within(promise, ms) {
  let timer
  try {
    return await Promise.race([promise, new Promise((_, reject) => { timer = setTimeout(() => reject(new Error('timed out')), ms) })])
  } finally {
    clearTimeout(timer)
  }
}

test('a status subscription is acknowledged before any request, and a held subscription times out', async () => {
  const h = harness()
  const port = 28195
  const server = bridge(() => h.client, digest, { port, models: canonicalModels })
  await new Promise(resolve => server.listen(port, '127.0.0.1', resolve))
  try {
    const controller = new AbortController()
    const ready = Promise.withResolvers()
    const events = []
    const reading = (async () => { for await (const e of watchStatus({ bearer: localKey, port, signal: controller.signal, onReady: ready.resolve })) events.push(e) })().catch(() => {})
    await within(ready.promise, 2000)
    assert.equal(events.length, 0)
    assert.equal(h.calls.length, 0)
    controller.abort()
    await reading
  } finally {
    server.closeAllConnections()
    await new Promise(resolve => server.close(resolve))
  }
  const seen = []
  let readyCalled = false
  const fake = createPlainServer((req, res) => {
    seen.push({ url: req.url, auth: req.headers.authorization })
    if (req.url !== '/v1/models') return
    res.writeHead(403, { 'x-ocx-nearai-proof': createHmac('sha256', Buffer.from(digest, 'hex')).update(req.headers['x-ocx-nearai-challenge'] ?? '').digest('base64url') })
    res.end()
  })
  await new Promise(resolve => fake.listen(28194, '127.0.0.1', resolve))
  try {
    const started = Date.now()
    await assert.rejects(async () => { for await (const e of watchStatus({ bearer: localKey, port: 28194, setupMs: 200, onReady: () => { readyCalled = true } })) void e })
    assert.ok(Date.now() - started < 2000)
    assert.equal(readyCalled, false)
    assert.equal(seen[0].auth, undefined)
    assert.equal(seen[0].url, '/v1/models')
  } finally {
    fake.closeAllConnections()
    await new Promise(resolve => fake.close(resolve))
  }
})

test('a reasoning-only assistant turn round trips into the next request', () => {
  const user = { role: 'user', content: 'hi' }
  const out = toVerifiedChat({ model: target, messages: [user, { role: 'assistant', content: null, reasoning_content: 'why' }, user] }, canonicalModels)
  assert.deepEqual(out.messages[1], { role: 'assistant', content: null, reasoning_content: 'why' })
  assert.throws(() => toVerifiedChat({ model: target, messages: [user, { role: 'assistant', content: null, reasoning_content: '' }, user] }, canonicalModels))
  assert.throws(() => toVerifiedChat({ model: target, messages: [user, { role: 'assistant', content: null }, user] }, canonicalModels))
})

test('the bridge serves only an explicit injected catalog and has no default model', async () => {
  assert.throws(() => bridge(() => ({}), digest, {}), /models/)
  assert.throws(() => createVerifier(() => ({})), /models/)
  const ids = ['fixture-org/alpha-tee-chat', 'fixture-org/beta-e2ee-chat']
  const h = harness(undefined, undefined, ids)
  assert.deepEqual(JSON.parse((await h.send(payload, '/v1/models', {}, 'GET')).text).data.map(r => r.id), ids)
  assert.equal((await h.send({ ...payload, model: target })).status, 400)
  assert.equal(h.calls.length, 0)
})

test('the verified model list is a startup snapshot reused by every /v1/models request', async () => {
  const h = harness()
  let made = 0
  const send = requester(bridge(() => { made++; return h.client }, digest, { models: canonicalModels }))
  const lists = []
  for (let i = 0; i < 3; i++) lists.push((await send(payload, '/v1/models', {}, 'GET')).text)
  assert.equal(new Set(lists).size, 1)
  assert.deepEqual(JSON.parse(lists[0]).data.map(r => r.id), canonicalModels)
  assert.equal(made, 0)
  assert.equal(h.calls.length, 0)
})
