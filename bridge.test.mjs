import { test } from 'node:test'
import assert from 'node:assert/strict'
import { generateKeyPairSync, createHash } from 'node:crypto'
import { EventEmitter } from 'node:events'
import { Readable } from 'node:stream'
import { ApiError, AttestationClient, InferenceClient, VerificationError } from '@nearai/inference-sdk/node'
import { verifiedClient, bridge, discoverCatalog, upstreamStatus, runtimeSafe, createVerifier, defaultPort, watchStatus, statusEvent, gateOpens } from './bridge.mjs'
import { withCompleteSetPolicy } from './inference.mjs'
import { installEvidencePolicy, observeGpuThrottling, PolicyRefusal } from './transport.mjs'
import { proveCatalog } from './catalog.mjs'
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
  const completion = { model: target, id: proof.id, created: 100, usage: { prompt_tokens: 8, completion_tokens: 2, total_tokens: 10 },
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
    const bytes = Buffer.from(JSON.stringify(body))
    const request = Object.assign(Readable.from([bytes]), {
      method, url: path,
      headers: { host: '127.0.0.1:' + port, 'content-type': 'application/json', 'content-length': String(bytes.length),
        authorization: 'Bearer ' + localKey, ...headers }
    })
    const response = Object.assign(new EventEmitter(), {
      status: 200, headers: {}, setHeader(key, value) { this.headers[key] = value },
      writeHead(status, headers = {}) { this.status = status; Object.assign(this.headers, headers) }
    })
    return new Promise(resolve => {
      response.end = (text, done) => { resolve({ status: response.status, text, headers: response.headers }); done?.(); response.emit('finish') }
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
  assert.deepEqual(rows.at(-1).usage, h.completion.usage)
  const plain = JSON.parse((await h.send({ ...payload, stream: false })).text)
  assert.deepEqual(plain.choices[0].message.tool_calls, [sampleCall])
  assert.equal(h.calls.length, 2)
  h.calls.forEach(c => { assert.equal(c.stream, false); assert.match(c.cache_salt, /^[A-Za-z0-9_-]{43}$/) })
  assert.equal(h.calls[0].cache_salt, h.calls[1].cache_salt)
  const h2 = harness()
  h2.completion.choices[0].finish_reason = 'length'
  assert.equal(JSON.parse((await h2.send({ ...payload, stream: false })).text).choices[0].finish_reason, 'length')
})

test('OCX can offer coding tools alongside blocked functions but cannot select a blocked one', async () => {
  const h = harness()
  const blocked = ['web_search', 'image_gen', 'tool_search', 'mcp__example__lookup'].map(name => ({ type: 'function', function: { name } }))
  const mixed = { ...payload, tools: [...payload.tools, ...blocked], tool_choice: 'auto', reasoning_effort: 'medium' }
  assert.equal((await h.send(mixed)).status, 200)
  assert.deepEqual(h.calls[0].tools.map(t => t.function.name), ['mock_lookup'])
  assert.equal((await h.send({ ...mixed, tool_choice: blocked[0] })).status, 400)
  assert.equal((await h.send({ ...mixed, tools: blocked })).status, 400)
  assert.equal((await h.send({ ...mixed, tools: [...payload.tools, { type: 'function', function: { name: '' } }] })).status, 400)
  assert.equal(h.calls.length, 1)
})

test('a signed stop with one forced tool call replays as tool_calls only for the selected function', async () => {
  const h = harness()
  const tool_choice = { type: 'function', function: { name: 'mock_lookup' } }
  const otherTool = { type: 'function', function: { name: 'other_lookup' } }
  const request = { ...payload, tools: [...payload.tools, otherTool], tool_choice }
  const choice = h.completion.choices[0]
  choice.message = { role: 'assistant', content: null, tool_calls: [sampleCall] }

  const plain = await h.send({ ...request, stream: false })
  assert.equal(plain.status, 200)
  assert.deepEqual(JSON.parse(plain.text).choices[0], { index: 0, message: choice.message, finish_reason: 'tool_calls' })
  const stream = await h.send(request)
  assert.match(stream.text, /"finish_reason":"tool_calls"/)
  assert.equal(choice.finish_reason, 'stop')
  assert.deepEqual(h.calls[0].tool_choice, tool_choice)
  for (const selection of ['auto', 'required', 'none', otherTool])
    assert.equal((await h.send({ ...request, tool_choice: selection })).status, 422)
  choice.finish_reason = 'length'
  assert.equal((await h.send(request)).status, 422)
  choice.finish_reason = 'stop'
  choice.message.tool_calls.push({ ...sampleCall, id: 'def' })
  assert.equal((await h.send(request)).status, 422)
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

test('concurrent requests share one client per model and keep their own receipts', async t => {
  t.mock.method(process, 'availableMemory', () => 1024 ** 3)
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
    const results = Array.from({ length: 16 }, (_, i) =>
      h.send({ ...payload, stream: false, messages: [{ role: 'user', content: 'prompt-' + i }] }).then(r => { settled++; return r }))
    const deadline = Date.now() + 2000
    while (gates.size < results.length && Date.now() < deadline) await tick()
    assert.equal(sends, results.length)
    const ids = order([...gates.keys()])
    for (const id of ids.slice(0, -1)) gates.get(id).resolve()
    for (let i = 0; i < 5; i++) await tick()
    assert.equal(settled, results.length - 1)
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
  h.client.verifyResponse = async id => {
    seen.push(id)
    if (seen.length === 1) throw Object.assign(new Error(), { name: 'ApiError', failure: { code: 'api.completion_signature_unavailable' } })
    if (seen.length === 2) throw Object.assign(new Error(), { name: 'ApiError', retryable: true,
      failure: { code: 'api.transport_failed', details: { resource: 'completion_signature' } } })
    if (seen.length < 6) throw receiptError([404, 500, 503][seen.length - 3])
    return h.proof
  }
  assert.equal((await h.send({ ...payload, stream: false })).status, 200)
  assert.deepEqual(seen, Array(6).fill('chat-1'))
  assert.equal(h.calls.length, 1)
  for (const [error, lookups] of [[receiptError(400), 1], [receiptError(503, 'model_attestation'), 1],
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

test('cancelled work retains its receipts without blocking new requests', async t => {
  t.mock.method(process, 'availableMemory', () => 1024 ** 3)
  const h = harness(30)
  const pending = Promise.withResolvers()
  const verify = h.client.verify
  h.client.verify = () => pending.promise
  const guard = setTimeout(() => {}, 1000)
  try {
    const cancelled = await Promise.all(Array.from({ length: 4 }, () => h.send()))
    cancelled.forEach(r => assert.equal(r.status, 422))
    assert.equal(h.stats.clears, 0)
    h.client.verify = verify
    assert.equal((await h.send({ ...payload, stream: false })).status, 200)
    assert.equal(h.stats.clears, 1)
    pending.resolve(await verify())
    await tick()
    assert.equal(h.calls.length, 1)
    assert.equal(h.stats.clears, 2)
  } finally {
    clearTimeout(guard)
  }
})

test('queued disconnects release their place and never send, active cancellation reaches the SDK', async t => {
  t.mock.method(process, 'availableMemory', () => 1)
  const h = harness()
  const pending = Promise.withResolvers()
  const responses = []
  h.server.prependListener('request', (_, res) => responses.push(res))
  let signal
  const send = h.client.chat.completions.create
  h.client.chat.completions.create = async (body, options) => {
    if (!signal) {
      signal = options.signal
      await pending.promise
      signal.throwIfAborted()
    }
    return send(body)
  }
  const active = h.send()
  await tick()
  const waiting = h.send()
  assert.equal((await h.send()).status, 503)
  responses[1].emit('close')
  assert.equal((await waiting).status, 503)
  const next = h.send()
  responses[0].emit('close')
  assert.equal(signal.aborted, true)
  await active
  assert.equal(h.calls.length, 0)
  assert.equal(h.stats.clears, 0)
  pending.resolve()
  assert.equal((await next).status, 200)
  assert.equal(h.calls.length, 1)
  assert.equal(h.stats.clears, 2)
})

test('uploads enforce the body limit with and without a declared length', async () => {
  const h = harness()
  const large = String(16 * 1024 * 1024 + 1)
  assert.equal((await h.send(payload, undefined, { 'content-length': large })).status, 413)
  const chunked = { 'content-length': undefined }
  assert.equal((await h.send({ ...payload, extra: 'x'.repeat(Number(large)) }, undefined, chunked)).status, 413)
  assert.equal((await h.send(payload, undefined, chunked)).status, 200)
  assert.equal(h.calls.length, 1)
})

test('queued HTTP uploads drain before execution and disconnected clients never reach the SDK', async t => {
  t.mock.method(process, 'availableMemory', () => 1)
  const h = harness()
  const pending = Promise.withResolvers()
  const started = Promise.withResolvers()
  h.client.verifyResponse = async () => { started.resolve(); await pending.promise; return h.proof }
  await new Promise(resolve => h.server.listen(0, '127.0.0.1', resolve))
  try {
    const active = h.send()
    await within(started.promise, 2000)
    function post(size) {
      const uploaded = Promise.withResolvers()
      const closed = Promise.withResolvers()
      h.server.prependOnceListener('request', (req, res) => {
        req.once('end', uploaded.resolve)
        res.once('close', () => closed.resolve(res.writableFinished))
      })
      const result = Promise.withResolvers()
      const client = httpRequest({ host: '127.0.0.1', port: h.server.address().port,
        method: 'POST', path: '/v1/chat/completions', agent: false,
        headers: { host: '127.0.0.1:' + defaultPort, 'content-type': 'application/json', authorization: 'Bearer ' + localKey }
      }, res => { res.resume(); res.once('end', () => result.resolve(res.statusCode)) })
      client.on('error', error => result.resolve(error.code))
      client.end(JSON.stringify({ ...payload, messages: [{ role: 'user', content: 'x'.repeat(size) }] }))
      return { client, uploaded: uploaded.promise, closed: closed.promise, result: result.promise }
    }
    for (const size of [100, 456247, 969247]) {
      const waiting = post(size)
      await within(waiting.uploaded, 2000)
      waiting.client.destroy()
      assert.equal(await within(waiting.closed, 2000), false)
    }
    const live = post(969247)
    await within(live.uploaded, 2000)
    assert.equal((await h.send()).status, 503)
    assert.equal(h.calls.length, 1)
    pending.resolve()
    assert.equal((await active).status, 200)
    assert.equal(await within(live.result, 2000), 200)
    assert.deepEqual(h.calls.map(body => body.messages[0].content.length), ['prompt_sentinel'.length, 969247])
    assert.equal((await h.send()).status, 200)
  } finally {
    pending.resolve()
    h.server.closeAllConnections()
    await new Promise(resolve => h.server.close(resolve))
  }
})

test('socket EOF cancels before a simultaneous receipt releases the permit', async t => {
  t.mock.method(process, 'availableMemory', () => 1)
  const h = harness()
  const pending = Promise.withResolvers()
  const started = Promise.withResolvers()
  h.client.verifyResponse = async () => { started.resolve(); await pending.promise; return h.proof }
  await new Promise(resolve => h.server.listen(0, '127.0.0.1', resolve))
  try {
    const active = h.send()
    await within(started.promise, 2000)
    const uploaded = Promise.withResolvers()
    const closed = Promise.withResolvers()
    h.server.prependOnceListener('request', (req, res) => {
      req.once('end', uploaded.resolve)
      req.socket.once('end', pending.resolve)
      res.once('close', closed.resolve)
    })
    const waiting = httpRequest({ host: '127.0.0.1', port: h.server.address().port,
      method: 'POST', path: '/v1/chat/completions', agent: false,
      headers: { host: '127.0.0.1:' + defaultPort, 'content-type': 'application/json', authorization: 'Bearer ' + localKey }
    })
    waiting.on('error', () => {})
    waiting.end(JSON.stringify(payload))
    await within(uploaded.promise, 2000)
    waiting.destroy()
    assert.equal((await within(active, 2000)).status, 200)
    await within(closed.promise, 2000)
    assert.equal(h.calls.length, 1)
    assert.equal((await h.send()).status, 200)
  } finally {
    pending.resolve()
    h.server.closeAllConnections()
    await new Promise(resolve => h.server.close(resolve))
  }
})

test('waiting for capacity respects the deadline even when SDK work is still pending', async t => {
  t.mock.method(process, 'availableMemory', () => 1)
  const h = harness(30)
  const pending = Promise.withResolvers()
  const verify = h.client.verify
  h.client.verify = () => pending.promise
  const guard = setTimeout(() => {}, 1000)
  try {
    const [active, queued] = await Promise.all([h.send(), h.send()])
    assert.equal(active.status, 422)
    assert.equal(queued.status, 503)
    h.client.verify = verify
    pending.resolve(await verify())
    await tick()
    assert.equal(h.calls.length, 0)
    assert.equal(h.stats.clears, 1)
    assert.equal((await h.send()).status, 200)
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
    { model: target, messages: [{ role: 'unknown', content: 'x' }] },
    { model: target, messages: [user, { role: 'tool', tool_call_id: 'nope', content: 'r' }] },
    { model: target, messages: [user, { role: 'assistant', content: null, tool_calls: [call] }, user] },
    { model: target, messages: [user, { role: 'assistant', content: 'a' }] },
    { model: target, messages: [user], tools: [{ type: 'function', function: { name: 'x', parameters: 'bad' } }] },
    { model: target, messages: [user], tool_choice: { type: 'function', function: { name: 'lookup' } } },
    { model: target, messages: [user], max_tokens: 0 }, { model: target, messages: [user], max_tokens: 2 ** 53 },
    { ...payload, reasoning_effort: { effort: 'medium' } }, { ...payload, reasoning_effort: ' ' },
    { model: target, messages: [user], stream_options: { include_usage: true } }
  ]) assert.throws(() => toVerifiedChat(bad, canonicalModels))
  const result = { id: 'c1', created: 1, model: target, usage: { prompt_tokens: 2, completion_tokens: 1, total_tokens: 3, secret: 'x' }, extra: 'x',
    choices: [{ finish_reason: 'stop', message: { role: 'assistant', content: 'a', other: 'x' } }] }
  const json = JSON.parse(replay(result, false))
  assert.deepEqual(json.choices[0].message, { role: 'assistant', content: 'a' })
  assert.deepEqual(json.usage, { prompt_tokens: 2, completion_tokens: 1, total_tokens: 3 })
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

test('reasoning effort reaches the SDK unchanged, including new upstream levels', async () => {
  for (const reasoning_effort of ['medium', 'future-level']) {
    const h = harness()
    assert.equal((await h.send({ ...payload, reasoning_effort })).status, 200)
    assert.equal(h.calls[0].reasoning_effort, reasoning_effort)
  }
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

test('slow and closed status observers do not delay other subscribers or verification', async t => {
  t.mock.method(process, 'availableMemory', () => 1024 ** 3)
  const h = harness()
  const watchers = Array.from({ length: 12 }, () => subscribe(h.server))
  assert.ok(watchers.every(w => w.response.status === 200))
  watchers[0].response.writableLength = 1e6
  assert.equal((await h.send({ ...payload, stream: false })).status, 200)
  assert.equal(watchers[0].response.destroyed, true)
  assert.equal(watchers[0].events.length, 0)
  assert.equal(watchers[1].events.length, 5)
  watchers[1].close()
  assert.equal((await h.send({ ...payload, stream: false })).status, 200)
  assert.equal(watchers[1].events.length, 5)
  assert.ok(watchers.slice(2).every(w => w.events.length === 10))
  for (const watcher of watchers) watcher.close()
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

import { createServer as createPlainServer, request as httpRequest } from 'node:http'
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

test('cutover signals a gap, reproves the new socket and leaves accepted chats alone', async () => {
  const h = harness()
  const next = harness()
  const listener = createPlainServer()
  const sockets = new Map()
  const challenges = new Set()
  let active = h.server
  await new Promise(resolve => listener.listen(0, '127.0.0.1', resolve))
  const port = listener.address().port
  listener.on('request', (req, res) => {
    req.headers.host = '127.0.0.1:' + defaultPort
    const challenge = req.headers['x-ocx-nearai-challenge']
    if (challenge) {
      assert.equal(req.headers.authorization, undefined)
      challenges.add(challenge)
      sockets.set(req.socket, active)
      if (challenges.size === 2) return res.writeHead(503, { connection: 'close' }).end()
    } else assert.equal(sockets.get(req.socket), active)
    active.emit('request', req, res)
  })
  const control = new AbortController()
  const first = Promise.withResolvers(), second = Promise.withResolvers()
  const signals = [], events = []
  const reading = (async () => {
    for await (const event of watchStatus({ bearer: localKey, port, signal: control.signal,
      onReady() {
        signals.push('ready')
        if (active === h.server) first.resolve()
        else second.resolve()
      }, onGap() { signals.push('gap') } })) {
      events.push(event.stage)
      if (event.stage === 'delivered') break
    }
  })()
  try {
    await within(first.promise, 2000)
    const pending = Promise.withResolvers(), started = Promise.withResolvers()
    h.client.chat.completions.create = () => { started.resolve(); return pending.promise }
    const reply = h.send()
    await within(started.promise, 2000)
    active = next.server
    h.server.emit('retire')
    pending.resolve(h.completion)
    assert.equal((await reply).status, 200)
    await within(second.promise, 2000)
    assert.equal((await next.send()).status, 200)
    await within(reading, 2000)
    assert.deepEqual(signals, ['ready', 'gap', 'ready'])
    assert.equal(sockets.size, 3)
    assert.equal(challenges.size, 3)
    assert.deepEqual(events.slice(-fullStages.length), fullStages)
    assert.equal(events.filter(stage => stage === 'delivered').length, 1)
  } finally {
    control.abort()
    listener.closeAllConnections()
    await new Promise(resolve => listener.close(resolve))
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

test('ordinary model reads reuse the current verified snapshot', async () => {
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

test('standalone verifiers isolate caches, survive SDK retirement and never forward caller keys', async () => {
  const h = harness(undefined, undefined, [target, other])
  const first = { ...payload, prompt_cache_key: 'local_sentinel' }
  for (const request of [first, first, payload, { ...payload, prompt_cache_key: 'other' }, { ...first, model: other }, first]) {
    h.completion.model = request.model
    h.proof.signature.signedText = request.model + ':request:response'
    h.node.gpuEvidence = h.calls.length === 1 && h.stats.made.length === 1 ? 'missing' : 'verified'
    if (h.node.gpuEvidence === 'missing') {
      assert.equal((await h.send(request)).status, 422)
      h.node.gpuEvidence = 'verified'
    }
    assert.equal((await h.send(request)).status, 200)
  }
  const [a, b, c, d, e, f] = h.calls.map(r => r.cache_salt)
  assert.equal(a, b)
  assert.equal(b, f)
  assert.equal(new Set([a, c, d, e]).size, 4)
  assert.doesNotMatch(JSON.stringify(h.calls), /prompt_cache_key|local_sentinel/)
  const next = harness()
  await next.send(first)
  assert.notEqual(next.calls[0].cache_salt, a)
})

test('production prefix reuse survives restart and stops when either credential changes', async () => {
  const h = harness()
  async function fresh(apiKey, bearer, prompt_cache_key) {
    const hash = createHash('sha256').update(bearer).digest('hex')
    const send = requester(bridge(() => h.client, hash, { models: canonicalModels, apiKey }))
    const r = await send({ ...payload, prompt_cache_key }, undefined, { authorization: 'Bearer ' + bearer })
    assert.equal(r.status, 200)
    const salt = h.calls.at(-1).cache_salt
    assert.match(salt, /^[A-Za-z0-9_-]{43}$/)
    assert.doesNotMatch(r.text, new RegExp(salt + '|provider_sentinel|local_sentinel'))
    return salt
  }
  const key = 'provider_sentinel'
  const first = await fresh(key, localKey)
  assert.equal(await fresh(key, localKey), first)
  const keyed = await fresh(key, localKey, 'local_sentinel')
  assert.equal(await fresh(key, localKey, 'local_sentinel'), keyed)
  assert.equal(new Set([first, keyed, await fresh(key + '2', localKey), await fresh(key, 'cd'.repeat(32))]).size, 4)
  assert.doesNotMatch(JSON.stringify(h.calls), /provider_sentinel|local_sentinel/)
})

test('Chat and Responses token details survive verified JSON and SSE exactly once', async () => {
  const h = harness()
  const base = { prompt_tokens: 100, completion_tokens: 20, total_tokens: 120 }
  const expected = { ...base, prompt_tokens_details: { cached_tokens: 80 }, completion_tokens_details: { reasoning_tokens: 10 } }
  for (const usage of [expected, { ...base, prompt_cache_hit_tokens: 80, prompt_cache_miss_tokens: 20, reasoning_tokens: 10 },
    { input_tokens: 100, output_tokens: 20, total_tokens: 120, input_tokens_details: { cached_tokens: 80, raw: 'secret' },
      output_tokens_details: { reasoning_tokens: 10 } }]) {
    h.completion.usage = { ...usage, extra: 'secret' }
    assert.deepEqual(JSON.parse((await h.send({ ...payload, stream: false })).text).usage, expected)
    const stream = await h.send({ ...payload, stream_options: { include_usage: true } })
    const chunks = stream.text.trim().split('\n\n').slice(0, -1).map(row => JSON.parse(row.slice(6)))
    assert.deepEqual(chunks.filter(c => c.usage).map(c => c.usage), [expected])
    assert.doesNotMatch((await h.send()).text, /usage/)
  }
  for (const missing of [null, undefined]) {
    h.completion.usage = { ...base, prompt_cache_hit_tokens: missing, reasoning_tokens: missing }
    assert.deepEqual(JSON.parse((await h.send({ ...payload, stream: false })).text).usage, base)
  }
  h.completion.usage = { ...base, prompt_cache_hit_tokens: 0, reasoning_tokens: 0 }
  const zero = JSON.parse((await h.send({ ...payload, stream: false })).text).usage
  assert.equal(zero.prompt_tokens_details.cached_tokens, 0)
  assert.equal(zero.completion_tokens_details.reasoning_tokens, 0)
  h.completion.usage = { input_tokens: 100, output_tokens: 20, prompt_cache_miss_tokens: 20 }
  assert.deepEqual(JSON.parse((await h.send({ ...payload, stream: false })).text).usage,
    { prompt_tokens: 100, completion_tokens: 20, prompt_tokens_details: { cached_tokens: 80 } })
  delete h.completion.usage
  assert.doesNotMatch((await h.send({ ...payload, stream_options: { include_usage: true } })).text, /usage/)
})

test('incomplete or contradictory usage never turns a verified answer into a partial measurement', async () => {
  const h = harness()
  const base = { prompt_tokens: 100, completion_tokens: 20, total_tokens: 120 }
  for (const conflict of [
    { input_tokens: 99 }, { output_tokens: 21 }, { prompt_tokens: undefined }, { completion_tokens: null },
    { total_tokens: 121 }, { total_tokens: '120' }, { prompt_tokens: 2 ** 53 },
    { prompt_cache_hit_tokens: 97, prompt_cache_miss_tokens: 10 }, { prompt_cache_miss_tokens: '20' },
    { cached_tokens: 101 }, { prompt_cache_miss_tokens: 101 }, { reasoning_tokens: 21 },
    { input_tokens_details: { cached_tokens: 80 }, prompt_tokens_details: { cached_tokens: 81 } },
    { completion_tokens_details: { reasoning_tokens: 5 }, output_tokens_details: { reasoning_tokens: 4 } },
    ...[-1, 1.1, 2 ** 53, '12', {}].map(cached_tokens => ({ cached_tokens }))
  ]) {
    h.completion.usage = { ...base, ...conflict }
    const json = JSON.parse((await h.send({ ...payload, stream: false })).text)
    assert.equal(json.choices[0].message.content, 'result_sentinel')
    assert.ok(!('usage' in json))
    const stream = await h.send({ ...payload, stream_options: { include_usage: true } })
    assert.match(stream.text, /result_sentinel/)
    assert.doesNotMatch(stream.text, /usage/)
    assert.ok(stream.text.endsWith('data: [DONE]\n\n'))
  }
})

test('OCX native and translated text controls pass through without changing ordering', async () => {
  const h = harness(undefined, undefined, [{ id: target, context_length: 1000000 }])
  const controls = { stop: ['done'], seed: 0, temperature: 0, top_p: 0.8, frequency_penalty: -1, presence_penalty: 2,
    response_format: { type: 'json_schema', json_schema: { name: 'record', schema: { type: 'object' }, strict: true } } }
  const messages = [{ role: 'developer', content: 'policy' }, ...payload.messages,
    { role: 'assistant', content: 'ok', reasoning: 'a', reasoning_content: 'a' }, ...payload.messages]
  const r = await h.send({ ...payload, ...controls, messages, n: 1, store: false, tools: [], max_completion_tokens: 100000 })
  assert.equal(r.status, 200)
  assert.equal(r.headers.connection, 'close')
  const [body] = h.calls
  for (const [k, v] of Object.entries(controls)) assert.deepEqual(body[k], v)
  assert.equal(body.max_tokens, 100000)
  assert.equal(body.tools, undefined)
  assert.deepEqual(body.messages, [{ role: 'system', content: 'policy' }, ...payload.messages,
    { role: 'assistant', content: 'ok', reasoning_content: 'a' }, ...payload.messages])
  for (const bad of [{ stop: [''] }, { frequency_penalty: 3 }, { presence_penalty: '1' }, { max_tokens: null },
    { max_tokens: 1000001 }, { max_tokens: 1, max_completion_tokens: 1 }, { seed: 1.5 }, { n: 2 }, { store: true },
    { response_format: { type: 'json_schema', json_schema: { name: 't', schema: [] } } }, { prompt_cache_key: 5 },
    { messages: [{ role: 'assistant', content: 'ok', reasoning: 'a', reasoning_content: 'b' }, ...payload.messages] },
    ...['audio', 'logit_bias', 'logprobs', 'metadata', 'modalities', 'prediction', 'top_logprobs', 'user', 'service_tier',
      'provider', 'thinking', 'thinking_budget', 'cache_salt', 'unknown'].map(key => ({ [key]: 'private' }))]) {
    assert.equal((await h.send({ ...payload, ...bad })).status, 400)
  }
  assert.equal(h.calls.length, 1)
})

test('truncation carries usage even for required calls and never executes partial tools', async () => {
  const h = harness()
  h.completion.choices[0] = { finish_reason: 'length', message: { role: 'assistant', content: null } }
  const request = { ...payload, tool_choice: 'required', stream: false }
  const reply = JSON.parse((await h.send(request)).text)
  assert.equal(reply.choices[0].finish_reason, 'length')
  assert.equal(reply.usage.total_tokens, 10)
  h.completion.choices[0].message.tool_calls = [sampleCall]
  assert.equal((await h.send(request)).status, 422)
})

test('stage-specific failures keep sensitive diagnostics private and never invite a resend', async () => {
  for (const status of [400, 401, 402, 403, 404, 409, 422, 429, 500, 503]) {
    const h = harness()
    h.client.chat.completions.create = async () => { throw Object.assign(new Error('private_sentinel'), { status }) }
    const r = await h.send()
    const { error } = JSON.parse(r.text)
    assert.ok(error.message.includes('inference_http_' + status))
    assert.equal(error.retryable, false)
    assert.doesNotMatch(r.text, /sentinel/)
    assert.equal(r.headers['x-should-retry'], 'false')
    if (status === 402) assert.equal(error.type, 'payment_required')
    if (status === 429) assert.equal(error.code, 'rate_limit_exceeded')
  }
})

test('a blocked writer retains its permit until the deadline closes it', async t => {
  t.mock.method(process, 'availableMemory', () => 1)
  const h = harness(80)
  const started = Promise.withResolvers()
  const guard = setTimeout(() => {}, 1000)
  try {
    h.server.prependOnceListener('request', (_, res) => {
      const end = res.end
      res.end = () => { res.headersSent = true; started.resolve() }
      res.destroy = () => { res.emit('close'); end('closed') }
    })
    const first = h.send()
    await started.promise
    const queued = h.send()
    await tick()
    assert.equal(h.calls.length, 1)
    assert.equal((await first).text, 'closed')
    assert.equal((await queued).status, 200)
  } finally {
    clearTimeout(guard)
  }
})

test('expired incomplete upload is destroyed before any send', async () => {
  const h = harness(30)
  const guard = setTimeout(() => {}, 1000)
  try {
    let upload
    h.server.prependOnceListener('request', req => {
      upload = req
      req.complete = false
      req._read = () => {}
    })
    assert.equal((await h.send()).status, 422)
    assert.equal(upload.destroyed, true)
    assert.equal(h.calls.length, 0)
  } finally {
    clearTimeout(guard)
  }
})

test('RC1 wrapping a local report refusal cannot trigger another check or send', async () => {
  const h = harness(500)
  let checks = 0
  class MalformedReport extends InferenceClient {
    createGatewayFetch() {
      return async () => { checks++; return new Response('{') }
    }
    createVerificationState(model) {
      const api = new AttestationClient({ apiKey: 'test', fetch: this.createGatewayFetch() })
      return api.fetchModelAttestations({ model, keyMode: 'ephemeral' })
    }
  }
  const client = new (withCompleteSetPolicy(MalformedReport))({ apiKey: 'test' })
  h.client.verify = model => client.verify(model)
  const r = await h.send()
  assert.equal(r.status, 422)
  assert.match(r.text, /attestation_report_malformed/)
  assert.equal(checks, 1)
  assert.equal(h.calls.length, 0)
})

test('RC1 wrapping a transport refusal ends receipt lookup without replay', async () => {
  const h = harness(500)
  let checks = 0
  const api = new AttestationClient({ apiKey: 'test', fetch: async () => {
    checks++
    throw new Error('private', { cause: new PolicyRefusal('transport.content_encoding') })
  } })
  h.client.verifyResponse = completionId => api.fetchCompletionSignature({ completionId })
  const r = await h.send()
  assert.equal(r.status, 422)
  assert.match(r.text, /receipt_transport_content_encoding/)
  assert.doesNotMatch(r.text, /private|sentinel/)
  assert.equal(r.headers['x-should-retry'], 'false')
  assert.equal(checks, 1)
  assert.equal(h.calls.length, 1)
})

test('only transient SDK evidence failures retry before a single send', async () => {
  const h = harness()
  const original = h.client.verify
  const errors = [
    new Error('private', { cause: new ApiError({ code: 'api.transport_failed', details: { resource: 'model_attestation', reason: 'request' }, retryable: true }) }),
    new ApiError({ code: 'api.transport_failed', details: { resource: 'gateway_attestation', reason: 'request' }, retryable: true },
      { cause: Object.assign(new Error('timeout'), { code: 'transport.timeout' }) }),
    new VerificationError({ code: 'gpu.nras_request_failed', details: { reason: 'transport' }, retryable: true }),
    new ApiError({ code: 'api.http_status', details: { resource: 'model_attestation', status: 503 }, retryable: true })
  ]
  h.client.verify = async () => {
    if (errors.length) throw errors.shift()
    return original()
  }
  assert.equal((await h.send()).status, 200)
  assert.equal(h.calls.length, 1)
  for (const [error, reason] of [
    [new VerificationError({ code: 'gpu.attestation_rejected', details: { source: 'nras' } }), 'gpu_attestation_rejected'],
    [Object.assign(new Error('private'), { code: 'candidate_unverified' }), 'candidate_unverified'],
    [new ApiError({ code: 'api.http_status', details: { resource: 'model_attestation', status: 429 }, retryable: true }), 'http_429'],
    [Object.assign(new Error('private'), { code: 'private' }), 'failed']
  ]) {
    let attempts = 0
    h.client.verify = async () => { attempts++; throw error }
    const r = await h.send()
    assert.ok(r.text.includes('attestation_' + reason))
    assert.doesNotMatch(r.text, /private/)
    assert.equal(attempts, 1)
    assert.equal(h.calls.length, 1)
  }
})

test('confirmed GPU evidence throttling returns 429 without retrying or submitting', async () => {
  for (const code of ['gpu.nras_request_failed', 'gpu.jwks_request_failed']) {
    const h = harness(500)
    let checks = 0
    h.client.verify = async () => {
      if (++checks > 1) throw new Error('unexpected retry')
      throw new Error('private', { cause: new VerificationError({ code,
        details: { reason: 'http_status', status: 429 }, retryable: true }) })
    }
    const response = await h.send()
    assert.equal(response.status, 429)
    assert.equal(JSON.parse(response.text).error.code, 'rate_limit_exceeded')
    assert.match(response.text, /attestation_http_429/)
    assert.doesNotMatch(response.text, /private/)
    assert.equal(checks, 1)
    assert.equal(h.calls.length, 0)
  }
})

test('GPU failures survive RC1 aggregation and a throttle drains unfinished work', { timeout: 3000 }, async t => {
  const nonce = '00'.repeat(32)
  const candidate = { nonce, signer: { signingAlgo: 'ed25519', signingAddress: nonce }, intelQuote: 'invalid',
    nvidiaPayload: JSON.stringify({ nonce, arch: 'HOPPER', evidence_list: [] }) }
  let counts, throttle, stalled, respond
  t.mock.method(globalThis, 'fetch', (url, init) => respond(init))
  respond = async ({ method }) => {
    if (++counts[method] === 1) return new Response(null, { status: 503 })
    if (method !== throttle) return stalled.promise
    await tick()
    return new Response(null, { status: 429 })
  }
  installEvidencePolicy()
  class MixedReplicas extends InferenceClient {
    createVerificationState(model) {
      return this.verifyModelAttestations({ model, signal: new AbortController().signal, transport: {
        fetchModelMetadata: async () => ({ providerType: 'vllm', attestationSupported: true }),
        fetchModelAttestations: async () => ({ clientBinding: { nonce }, attestations: [candidate, candidate] })
      } })
    }
  }
  for (throttle of ['POST', 'GET']) {
    counts = { GET: 0, POST: 0 }
    stalled = Promise.withResolvers()
    const h = harness(500)
    const client = new (withCompleteSetPolicy(MixedReplicas))({ apiKey: 'test' })
    h.client.verify = model => client.verify(model)
    try {
      const r = await h.send()
      assert.equal(r.status, 429)
      assert.match(r.text, /attestation_http_429/)
      assert.deepEqual(counts, { GET: 2, POST: 2 })
      assert.equal(h.calls.length, 0)
    } finally {
      stalled.resolve(new Response(null, { status: 503 }))
    }
  }

  const jwks = 'https://nras.attestation.nvidia.com/.well-known/jwks.json'
  const nras = 'https://nras.attestation.nvidia.com/v3/attest/gpu'
  const sibling = Promise.withResolvers(), verifier = Promise.withResolvers()
  let siblingSignal, lateError, drained = false
  respond = async ({ method, signal }) => {
    if (method === 'GET') return new Response(null, { status: 429 })
    siblingSignal = signal
    return sibling.promise
  }
  const observed = observeGpuThrottling(async () => {
    void fetch(nras, { method: 'POST', body: '{}' })
    await tick()
    await fetch(jwks)
    await verifier.promise
    lateError = await fetch(jwks).catch(error => error)
    throw new PolicyRefusal('candidate_unverified')
  })
  const throttleError = await observed.catch(error => error)
  assert.equal(throttleError.status, 429)
  assert.equal(siblingSignal.aborted, true)
  const completion = throttleError.drained.then(() => { drained = true })
  await tick()
  assert.equal(drained, false)
  verifier.resolve()
  await tick()
  assert.equal(drained, false)
  assert.equal(lateError?.name, 'AbortError')
  sibling.resolve(new Response(null, { status: 503 }))
  await completion

  // A GPU throttle cannot abort shared CPU collateral that an unrelated check still needs.
  const collateral = Promise.withResolvers()
  let shared, cpuSignal
  respond = async ({ signal }) => {
    if (cpuSignal) return new Response(null, { status: 429 })
    cpuSignal = signal
    return collateral.promise
  }
  const first = observeGpuThrottling(async () => {
    shared = fetch('https://kdsintf.amd.com/vcek/v1/Turin/crl')
    await fetch(jwks)
    await shared
  })
  const second = observeGpuThrottling(() => shared)
  const limited = await first.catch(error => error)
  assert.equal(limited.status, 429)
  assert.equal(cpuSignal.aborted, false)
  collateral.resolve(new Response('shared'))
  assert.equal(await (await second).text(), 'shared')
  await limited.drained

  for (const status of [503, undefined]) {
    const h = harness(500)
    respond = async () => {
      if (!status) throw new TypeError('network loss')
      return new Response(null, { status })
    }
    const verified = h.client.verify
    let attempts = 0
    h.client.verify = () => ++attempts > 1 ? verified() : observeGpuThrottling(async () => {
      await Promise.allSettled([Promise.resolve('verified replica'), fetch(jwks)])
      throw new PolicyRefusal('candidate_unverified')
    })
    assert.equal((await h.send()).status, 200)
    assert.equal(attempts, 2)
    assert.equal(h.calls.length, 1)
  }
})

test('attestation backoff stops at the original deadline without a submission', async () => {
  const h = harness(30, { baseMs: 100, maxMs: 100 })
  let checks = 0
  h.client.verify = async () => {
    checks++
    throw new ApiError({ code: 'api.transport_failed', details: { resource: 'model_attestation', reason: 'request' }, retryable: true })
  }
  assert.match((await h.send()).text, /attestation_timeout/)
  await new Promise(resolve => setTimeout(resolve, 120))
  assert.equal(checks, 1)
  assert.equal(h.calls.length, 0)
})

test('a queued bare name cannot switch providers on refresh', async t => {
  t.mock.method(process, 'availableMemory', () => 1)
  const h = harness()
  const receipt = Promise.withResolvers()
  const waiting = Promise.withResolvers()
  h.client.verifyResponse = () => { waiting.resolve(); return receipt.promise }
  const model = target.split('/')[1]
  const send = requester(bridge(() => h.client, digest, { models: canonicalModels,
    discover: async () => [{ id: 'replacement/' + model }] }))
  const active = send()
  await waiting.promise
  const queued = send({ ...payload, model })
  await tick()
  const refreshed = await send(payload, '/v1/models', { 'cache-control': 'no-cache' }, 'GET')
  receipt.resolve(h.proof)
  assert.equal(refreshed.status, 200)
  assert.equal((await active).status, 200)
  assert.equal((await queued).status, 400)
  assert.equal(h.calls.length, 1)
})

test('one authenticated refresh replaces routes without interrupting a pending receipt', async () => {
  const h = harness()
  const discovery = Promise.withResolvers()
  const receipt = Promise.withResolvers()
  const waiting = Promise.withResolvers()
  h.client.verifyResponse = () => { waiting.resolve(); return receipt.promise }
  let reads = 0
  const send = requester(bridge(() => h.client, digest, { models: canonicalModels,
    discover: async previous => {
      assert.deepEqual(previous, canonicalModels)
      reads++
      return discovery.promise
    } }))
  const list = headers => send(payload, '/v1/models', headers, 'GET')
  const headers = { 'cache-control': 'no-cache' }
  assert.equal((await list({ ...headers, authorization: '' })).status, 403)
  assert.equal(reads, 0)
  const active = send()
  await waiting.promise
  const refreshes = [list(headers), list(headers)]
  assert.equal(reads, 1)
  assert.equal(JSON.parse((await list()).text).data[0].id, target)
  discovery.resolve([{ id: other, context_length: 100 }])
  for (const result of await Promise.all(refreshes)) assert.equal(JSON.parse(result.text).data[0].id, other)
  assert.equal((await send()).status, 400)
  receipt.resolve(h.proof)
  assert.equal((await active).status, 200)
  h.completion.model = other
  h.proof.signature.signedText = other + ':request:response'
  assert.equal((await send({ ...payload, model: other, max_tokens: 101 })).status, 400)
  assert.equal((await send({ ...payload, model: other })).status, 200)
  assert.equal(h.calls.length, 2)
})

test('failed or empty refresh keeps the last snapshot, a later refresh can succeed', async () => {
  const h = harness()
  let reads = 0
  const send = requester(bridge(() => h.client, digest, { models: canonicalModels, discover: async () => {
    if (++reads === 1) throw new Error('private_sentinel')
    return reads === 2 ? [] : [{ id: target, context_length: 400 }]
  } }))
  const refresh = () => send(payload, '/v1/models', { 'cache-control': 'no-cache' }, 'GET')
  for (let i = 0; i < 2; i++) {
    const result = await refresh()
    assert.equal(result.status, 503)
    assert.doesNotMatch(result.text, /sentinel/)
    assert.equal((await send()).status, 200)
  }
  assert.equal(JSON.parse((await refresh()).text).data[0].context_length, 400)
  assert.equal((await send()).status, 200)
  assert.equal(new Set(h.calls.map(c => c.cache_salt)).size, 1)
})

test('a failed guest cache write cannot publish routes that would roll back on restart', async () => {
  const h = harness()
  const apiKey = 'provider_sentinel'
  let saved
  const send = requester(bridge(() => h.client, digest, { models: canonicalModels, apiKey,
    discover: async () => [{ id: other }],
    writeCatalog: (path, next, key) => {
      assert.equal(key, apiKey)
      const retry = saved !== undefined
      saved = next
      return retry
    } }))
  const list = headers => send(payload, '/v1/models', headers, 'GET')
  const refresh = () => list({ 'cache-control': 'no-cache' })
  const rejected = await refresh()
  assert.equal(rejected.status, 503)
  assert.match(rejected.text, /catalog_write_failed/)
  assert.equal(JSON.parse((await list()).text).data[0].id, target)
  assert.equal((await send()).status, 200)
  assert.equal((await send({ ...payload, model: other })).status, 400)
  assert.deepEqual(JSON.parse((await refresh()).text).data, saved)
  assert.equal(saved[0].id, other)
  assert.equal((await send()).status, 400)
})

test('refresh stops proof scheduling and peer retries on GPU throttling, keeping the old routes', async () => {
  const h = harness()
  const calls = []
  let peer
  const send = requester(bridge(() => h.client, digest, { models: [target, other], discover: previous =>
    proveCatalog([{ id: other }, { id: target }, { id: 'new/model' }], (id, signal) => {
      calls.push(id)
      if (id === other) {
        peer = signal
        return new Promise(resolve => signal.addEventListener('abort', resolve, { once: true }))
      }
      throw new VerificationError({ code: 'gpu.jwks_request_failed',
        details: { reason: 'http_status', status: 429 }, retryable: true })
    }, { concurrency: 2, previous, statusOf: upstreamStatus })
  }))
  const response = await send(payload, '/v1/models', { 'cache-control': 'no-cache' }, 'GET')
  assert.equal(response.status, 429)
  assert.match(response.text, /catalog_proof_incomplete/)
  assert.deepEqual(calls, [other, target])
  assert.equal(peer.aborted, true)
  assert.equal((await send()).status, 200)
})

test('cold discovery rejects SDK throttling and transport loss but can exclude an unsupported model', async () => {
  const h = harness()
  const unsupported = 'org/unsupported'
  const data = [other, target, unsupported].map(id => ({ id, input_modalities: ['text'], output_modalities: ['text'] }))
  h.client.fetchModelCatalog = () => JSON.stringify({ data })
  const verify = h.client.verify
  let failure
  h.client.verify = async id => {
    if (id === unsupported) throw new ApiError({ code: 'api.http_status', details: { resource: 'model_attestation', status: 404 } })
    if (id === target && failure) throw new Error('wrapped', { cause: failure })
    return verify()
  }
  const discover = previous => discoverCatalog(() => h.client, previous)
  failure = new VerificationError({ code: 'gpu.jwks_request_failed', details: { reason: 'http_status', status: 429 }, retryable: true })
  await assert.rejects(discover(), error => upstreamStatus(error.cause) === 429)
  failure = new ApiError({ code: 'api.transport_failed', details: { resource: 'model_attestation', reason: 'request' }, retryable: true })
  await assert.rejects(discover(), /incomplete catalog/)
  failure = new VerificationError({ code: 'gpu.jwks_request_failed', details: { reason: 'http_status', status: 404 } })
  await assert.rejects(discover(), /incomplete catalog/)
  failure = new PolicyRefusal('candidate_unverified')
  await assert.rejects(discover(), /incomplete catalog/)
  failure = undefined
  assert.deepEqual((await discover()).map(m => m.id), [other, target])
  data.shift()
  assert.deepEqual((await discover([other, target])).map(m => m.id), [target])
  assert.equal(h.calls.length, 0)
})

test('throttled refreshes return immediately and share held proofs until settlement', async () => {
  const h = harness()
  const held = Promise.withResolvers()
  let recovered = false, reads = 0
  const send = requester(bridge(() => h.client, digest, { models: canonicalModels, discover: previous => {
    reads++
    return proveCatalog([{ id: other }, { id: target }], id => {
      if (recovered) return
      if (id === other) return held.promise
      throw { status: 429 }
    }, { concurrency: 2, previous })
  } }))
  const list = headers => send(payload, '/v1/models', headers, 'GET')
  const refresh = () => list({ 'cache-control': 'no-cache' })
  for (let i = 0; i < 4; i++) assert.equal((await refresh()).status, 429)
  assert.equal(reads, 1)
  assert.deepEqual(JSON.parse((await list()).text).data.map(m => m.id), [target])
  held.resolve()
  await tick()
  recovered = true
  assert.deepEqual(JSON.parse((await refresh()).text).data.map(m => m.id), [other, target])
  assert.equal(reads, 2)
})

test('a throttled check holds the refresh reservation through nested SDK cleanup', async () => {
  const pending = Promise.withResolvers()
  let reads = 0
  const h = harness()
  const send = requester(bridge(() => h.client, digest, { models: canonicalModels, discover: previous => {
    reads++
    return proveCatalog([{ id: target }], () => {
      if (reads === 1) throw Object.assign(new Error('busy'), { status: 429, drained: pending.promise })
    }, { previous })
  } }))
  const refresh = () => send(payload, '/v1/models', { 'cache-control': 'no-cache' }, 'GET')
  for (let i = 0; i < 4; i++) assert.equal((await refresh()).status, 429)
  assert.equal(reads, 1)
  pending.resolve()
  await tick()
  assert.equal((await refresh()).status, 200)
  assert.equal(reads, 2)
})
