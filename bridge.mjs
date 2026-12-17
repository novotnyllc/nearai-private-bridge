import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto'
import { addAbortListener } from 'node:events'
import { closeSync, createReadStream, readFileSync, readlinkSync } from 'node:fs'
import { Agent, createServer, request as httpRequest } from 'node:http'
import { connect } from 'node:net'
import { setTimeout as sleep } from 'node:timers/promises'

import { canonicalModel, loadCatalog, proveCatalog, startupCatalog } from './catalog.mjs'
import { checkSignedChoice, replay, toVerifiedChat } from './chat.mjs'
import { PolicyInferenceClient } from './inference.mjs'
import { installEvidencePolicy } from './transport.mjs'

const limit = 16 * 1024 * 1024
const slots = 4
const maxObservers = 4
const observerLifetimeMs = 600_000
const receiptLifetimeMs = 60_000
export const defaultPort = 28142


// The policy client fixes the gateway, verifiers and limits, so only the credential varies.
export function verifiedClient(apiKey) {
  return new PolicyInferenceClient({ apiKey })
}

export async function attest(client, target) {
  const { gateway, models } = await client.verify(target)
  if (gateway.tlsBinding.kind !== 'attested' || gateway.tcbStatus !== 'UpToDate' ||
      !models.length || models.some(m => !m.signingPublicKey || m.gpuEvidence !== 'verified' ||
        m.tcbStatus !== 'UpToDate')) throw new Error('attestation')
  return models.length
}

function upstreamStatus(error) {
  if (typeof error?.status === 'number') return error.status
  const failure = error?.name === 'ApiError' ? error.failure : undefined
  return failure?.code === 'api.http_status' ? failure.details?.status : undefined
}

function retryAfterOf(error) {
  const headers = error?.headers
  const value = typeof headers?.get === 'function' ? headers.get('retry-after') : headers?.['retry-after']
  return typeof value === 'string' && /^\d{1,9}$/.test(value) ? value : undefined
}

// Only a pending signature lookup is repeated, on the same client and completion ID,
// at most twice and while the receipt record and the request deadline both last.
const pendingStatuses = new Set([404, 429, 502, 503, 504])

function pendingReceipt(error) {
  const failure = error?.name === 'ApiError' ? error.failure : undefined
  return failure?.code === 'api.http_status' && failure.details?.resource === 'completion_signature' &&
    pendingStatuses.has(failure.details.status)
}

async function receipt(client, id, signal, retry) {
  const expires = Date.now() + receiptLifetimeMs
  for (let attempt = 0; ; attempt++) {
    signal.throwIfAborted()
    if (Date.now() >= expires) throw new Error('receipt expired')
    try {
      const proof = await client.verifyResponse(id)
      // A proof that arrives after the receipt record lifetime is never released.
      if (Date.now() >= expires) throw new Error('receipt expired')
      return proof
    } catch (error) {
      if (attempt >= 2 || signal.aborted || !pendingReceipt(error)) throw error
      const delay = Math.min(retry.baseMs * 2 ** attempt, retry.maxMs)
      if (Date.now() + delay >= expires) throw error
      try {
        await sleep(delay, undefined, { signal })
      } catch {
        throw error
      }
    }
  }
}

async function verifiedAnswer(entry, payload, signal, retry, hold) {
  const { client } = entry
  signal.throwIfAborted()
  await attest(client, payload.model)
  signal.throwIfAborted()
  hold.sent = true
  // The single inference send. Nothing after this point repeats it.
  const sending = client.chat.completions.create(payload, { signal, maxRetries: 0 })
  // Handed to the SDK. This does not show that anything reached the network.
  hold.stage?.('sdk_submitted')
  const result = await sending
  if (!result.id || result.model !== payload.model || result.choices?.length !== 1) throw new Error('model')
  if (entry.ids.has(result.id)) throw new Error('duplicate')
  entry.ids.add(result.id)
  try {
    signal.throwIfAborted()
    hold.stage?.('receipt_pending')
    const proof = await receipt(client, result.id, signal, retry)
    if (proof.id !== result.id || proof.signatureKind !== 'provider_tee' ||
        !proof.attestations?.length || !proof.signature.signedText.startsWith(payload.model + ':')) {
      throw new Error('signature')
    }
    // Checks come from the verified proof only. Mixed or unmarked CPU evidence, TLS group and freshness stay unknown.
    const kinds = new Set(proof.attestations.map(a => a?.deployment?.runtimeMeasurements?.snpLaunchMeasurement ? 'amd-sev-snp'
      : a?.deployment?.runtimeMeasurements?.osImageHash ? 'intel-tdx' : 'unknown'))
    hold.checks = { cpu: kinds.size === 1 ? [...kinds][0] : 'unknown',
      gpu: proof.attestations.every(a => a?.gpuEvidence === 'verified') ? 'verified' : 'unknown',
      receipt: 'verified', tlsGroup: 'unknown', attestation: 'unknown' }
  } finally {
    entry.ids.delete(result.id)
  }
  const choice = result.choices[0]
  checkSignedChoice(choice)
  const calls = choice.message?.tool_calls ?? []
  const selected = payload.tool_choice
  // A length stop is safe only without tool calls, which could be cut off.
  if (!(['stop', 'tool_calls'].includes(choice.finish_reason) || (choice.finish_reason === 'length' && !calls.length)) ||
      choice.message?.role !== 'assistant' || choice.message.function_call ||
      !Array.isArray(calls) || (selected === 'none' && calls.length) ||
      ((selected === 'required' || selected?.type === 'function') && !calls.length) ||
      (payload.parallel_tool_calls === false && calls.length > 1) ||
      calls.some(call => call.type !== 'function' || typeof call.id !== 'string' || typeof call.function?.arguments !== 'string' ||
        (selected?.type === 'function' && call.function.name !== selected.function.name) ||
        !payload.tools?.some(t => t.function.name === call.function.name))) throw new Error('tool')
  return result
}

// One verified SDK client serves every request until a failure retires it.
// Receipt records are cleared only once no request on that client is still running.
function clientPool(newClient) {
  let current
  return {
    acquire() {
      current ??= { client: newClient(), users: 0, ids: new Set() }
      current.users++
      return current
    },
    retire(entry) {
      if (current === entry) current = undefined
    },
    release(entry) {
      if (--entry.users === 0) entry.client.clearResponseCache()
    }
  }
}

// The SDK's evidence and receipt APIs do not accept an abort signal. Race the
// exchange, but hold the client until the abandoned work actually settles.
async function boundedAnswer(pool, payload, signal, retry, hold) {
  signal.throwIfAborted()
  const entry = pool.acquire()
  const work = verifiedAnswer(entry, payload, signal, retry, hold)
  hold.work = work
  work.catch(() => pool.retire(entry)).finally(() => pool.release(entry))
  const deadline = Promise.withResolvers()
  const listener = addAbortListener(signal, () => deadline.reject(signal.reason))
  try {
    return await Promise.race([work, deadline.promise])
  } catch (error) {
    pool.retire(entry)
    throw error
  } finally {
    listener[Symbol.dispose]()
  }
}

// Exact canonical models only, one shared SDK client per model, a fresh secret
// cache_salt inside the encrypted body and a non-streaming upstream request.
export function createVerifier(newClient, retry = { baseMs: 500, maxMs: 8_000 }, models) {
  if (!Array.isArray(models)) throw new Error('models')
  const pools = new Map(models.map(name => [name, clientPool(() => newClient(name))]))
  return async function verify(payload, signal, hold = {}) {
    const pool = pools.get(payload?.model)
    if (!pool || !Array.isArray(payload.messages) || 'cache_salt' in payload) throw new Error('model')
    const request = { ...payload, stream: false, cache_salt: randomBytes(32).toString('base64url') }
    return boundedAnswer(pool, request, signal, retry, hold)
  }
}

export function bridge(newClient, localKeyHash, { timeoutMs = 175_000, retry = { baseMs: 500, maxMs: 8_000 },
  models, port = defaultPort, gate } = {}) {
  if (!/^[0-9a-f]{64}$/.test(localKeyHash)) throw new Error('missing access credential')
  if (!Number.isInteger(port) || port < 1024 || port > 65535 || port === 19347 || port === 19348) throw new Error('port')
  const host = '127.0.0.1:' + port
  const expected = Buffer.from(localKeyHash, 'hex')
  // Only an explicit, proven model list is served. There is no default model.
  if (!Array.isArray(models)) throw new Error('models')
  const entries = models.map(m => typeof m === 'string' ? { id: m, object: 'model', owned_by: 'nearai' } : m)
  const served = entries.map(m => m.id)
  const verify = createVerifier(newClient, retry, served)
  let admitted = 0
  // Until the supervisor's gate opens, only the HMAC challenge is answered.
  let gated = gate !== undefined
  gate?.then(() => { gated = false }, () => {})
  // Passive live status events only: no history, replay or storage. A slow observer is dropped, never waited on.
  const observers = new Set()
  const publish = event => {
    const line = 'data: ' + JSON.stringify(event) + '\n\n'
    for (const observer of observers) {
      if (observer.writableLength > 65_536) {
        observers.delete(observer)
        observer.destroy()
      } else observer.write(line)
    }
  }
  return createServer({ requestTimeout: 20_000, headersTimeout: 10_000 }, async (req, res) => {
    const hold = {}
    const fail = (status, retryAfter) => {
      if (res.destroyed || res.headersSent) return
      const headers = { 'content-type': 'application/json', 'cache-control': 'no-store', connection: 'close' }
      if (retryAfter) headers['retry-after'] = retryAfter
      // Once inference may have been sent, the caller must not resend it.
      if (hold.sent) headers['x-should-retry'] = 'false'
      res.writeHead(status, headers)
      res.end(hold.sent ? '{"error":{"message":"NEAR AI request refused","retryable":false}}' : '{"error":{"message":"NEAR AI request refused"}}')
    }
    // Authenticate the listening service before provisioning the local bearer.
    const challenge = req.headers['x-ocx-nearai-challenge']
    if (req.method === 'GET' && req.url === '/v1/models' && req.headers.host === host &&
        !req.headers.origin && !req.headers.authorization && /^[A-Za-z0-9_-]{43}$/.test(challenge)) {
      // Only this answer may keep the connection open, so a status reader can send its bearer on the proven socket.
      res.writeHead(403, { 'content-type': 'application/json', 'cache-control': 'no-store',
        'x-ocx-nearai-proof': createHmac('sha256', expected).update(challenge).digest('base64url') })
      return res.end('{"error":{"message":"NEAR AI request refused"}}')
    }
    if (gated) return fail(503)
    const header = req.headers.authorization ?? ''
    const auth = createHash('sha256').update(header.slice(7)).digest()
    if (req.headers.host !== host || req.headers.origin !== undefined ||
        !header.startsWith('Bearer ') || !timingSafeEqual(auth, expected)) return fail(403)
    res.setHeader('cache-control', 'no-store')
    res.setHeader('content-type', 'application/json')
    if (req.method === 'GET' && req.url === '/v1/models') {
      return res.end(JSON.stringify({ object: 'list', data: entries }))
    }
    if (req.method === 'GET' && req.url === '/v1/status') {
      if (observers.size >= maxObservers) return fail(503)
      res.writeHead(200, { 'content-type': 'text/event-stream', 'cache-control': 'no-store' })
      observers.add(res)
      // Acknowledge the subscription before the first event.
      res.flushHeaders()
      const timer = setTimeout(() => res.end(), observerLifetimeMs)
      timer.unref?.()
      res.once('close', () => {
        clearTimeout(timer)
        observers.delete(res)
      })
      return
    }
    if (req.method !== 'POST' || req.url !== '/v1/chat/completions') return fail(404)
    if (!/^application\/json(?:;|$)/i.test(req.headers['content-type'] ?? '')) return fail(415)
    if (admitted >= slots) return fail(503)
    admitted++
    // A slot stays taken until abandoned SDK work settles, so at most four operations ever run.
    // The overall deadline starts at admission.
    const controller = new AbortController()
    const signal = AbortSignal.any([controller.signal, AbortSignal.timeout(timeoutMs)])
    res.once('close', () => {
      controller.abort()
      // A disconnect before the reply finished is a cancellation, even after proof.
      hold.stage?.('cancelled')
    })
    try {
      let size = 0
      const chunks = []
      for await (const chunk of req) {
        size += chunk.length
        if (size > limit) return fail(413)
        chunks.push(chunk)
      }
      let body, payload
      try {
        body = JSON.parse(Buffer.concat(chunks).toString('utf8'))
        if (typeof body?.model === 'string') body.model = canonicalModel(body.model, served) ?? body.model
        payload = toVerifiedChat(body, served)
      } catch {
        return fail(400)
      }
      // A random dispatch ID per request. Inbound IDs are never used.
      const dispatch = randomBytes(16).toString('hex')
      let ended = false
      hold.stage = (stage, checks, policy) => {
        if (ended) return
        ended = ['delivered', 'failed', 'cancelled'].includes(stage)
        publish(checks ? { dispatch, stage, checks, policy } : { dispatch, stage })
      }
      hold.stage('checking')
      const answer = await verify(payload, signal, hold)
      signal.throwIfAborted()
      // Policy the client enforces, kept apart from what the proof showed.
      hold.stage('verified', hold.checks, { e2ee: 'v4', modelKeyMode: 'ephemeral', ohttp: true })
      const serialized = replay(answer, body.stream === true, body.stream_options?.include_usage === true)
      res.setHeader('x-nearai-verified', 'e2ee-v4-provider-tee')
      if (body.stream) res.setHeader('content-type', 'text/event-stream')
      res.end(serialized, () => hold.stage('delivered'))
    } catch (error) {
      hold.stage?.(controller.signal.aborted ? 'cancelled' : 'failed')
      // Provider errors can contain request data. Never forward or log them.
      // Only an overload status before any send passes through.
      const upstream = upstreamStatus(error)
      const status = !hold.sent && (upstream === 429 || upstream === 503) ? upstream : 422
      fail(status, status === 422 ? undefined : retryAfterOf(error))
    } finally {
      Promise.resolve(hold.work).catch(() => {}).finally(() => { admitted-- })
    }
  })
}

// Read-only status check: follows the live event stream and yields only known stages.
const stages = new Set(['checking', 'sdk_submitted', 'receipt_pending', 'verified', 'delivered', 'failed', 'cancelled'])

const checkValues = { cpu: ['intel-tdx', 'amd-sev-snp', 'unknown'], gpu: ['verified', 'unknown'], receipt: ['verified'],
  tlsGroup: ['unknown'], attestation: ['unknown'] }
const policyValues = { e2ee: ['v4'], modelKeyMode: ['ephemeral'], ohttp: [true] }
const exact = (value, allowed) => value !== null && typeof value === 'object' && !Array.isArray(value) &&
  Object.keys(value).length === Object.keys(allowed).length && Object.entries(allowed).every(([k, v]) => v.includes(value[k]))

// Fixed schema only. Anything else is dropped, and only expected values are copied out.
export function statusEvent(event) {
  if (event === null || typeof event !== 'object' || Array.isArray(event) || !/^[0-9a-f]{32}$/.test(event.dispatch) || !stages.has(event.stage)) return
  if (event.stage !== 'verified') return Object.keys(event).length === 2 ? { dispatch: event.dispatch, stage: event.stage } : undefined
  if (Object.keys(event).length !== 4 || !exact(event.checks, checkValues) || !exact(event.policy, policyValues)) return
  return { dispatch: event.dispatch, stage: event.stage,
    checks: Object.fromEntries(Object.keys(checkValues).map(k => [k, event.checks[k]])),
    policy: Object.fromEntries(Object.keys(policyValues).map(k => [k, event.policy[k]])) }
}

function get(agent, port, path, headers, signal) {
  return new Promise((resolve, reject) => {
    const req = httpRequest({ agent, host: '127.0.0.1', port, path, method: 'GET', headers, signal }, resolve)
    req.on('error', reject)
    req.end()
  })
}

// The listener must answer the HMAC challenge before the bearer is sent, on the same connection.
// The connection is never reopened, so a replaced listener never receives the bearer.
export async function* watchStatus({ bearer, port = defaultPort, signal, setupMs = 5_000, onReady } = {}) {
  if (typeof bearer !== 'string' || !/^[\x21-\x7e]{16,512}$/.test(bearer)) throw new Error('bearer')
  if (!Number.isInteger(port) || port < 1024 || port > 65535) throw new Error('port')
  const socket = connect({ host: '127.0.0.1', port })
  let opened = false
  const agent = new Agent({ keepAlive: true, maxSockets: 1 })
  agent.createConnection = () => {
    if (opened) throw new Error('reconnect refused')
    opened = true
    return socket
  }
  // A listener that holds the connection without answering is dropped before any credential is sent.
  const stall = setTimeout(() => socket.destroy(new Error('listener timeout')), setupMs)
  try {
    // Wait until the proven connection is free again, or fail if the listener closed it.
    const reusable = new Promise((resolve, reject) => {
      socket.once('free', () => setImmediate(resolve))
      socket.once('close', () => reject(new Error('listener closed')))
    })
    reusable.catch(() => {})
    const challenge = randomBytes(32).toString('base64url')
    const first = await get(agent, port, '/v1/models', { 'x-ocx-nearai-challenge': challenge }, signal)
    const proof = Buffer.from(String(first.headers['x-ocx-nearai-proof'] ?? ''), 'base64url')
    first.resume()
    await new Promise(resolve => { first.once('end', resolve); first.once('close', resolve) })
    const want = createHmac('sha256', createHash('sha256').update(bearer).digest()).update(challenge).digest()
    if (first.statusCode !== 403 || proof.length !== want.length || !timingSafeEqual(proof, want)) throw new Error('listener')
    await reusable
    if (socket.destroyed) throw new Error('listener closed')
    const res = await get(agent, port, '/v1/status', { authorization: 'Bearer ' + bearer, accept: 'text/event-stream' }, signal)
    if (res.statusCode !== 200 || !/^text\/event-stream(?:;|$)/.test(res.headers['content-type'] ?? '')) throw new Error('status ' + res.statusCode)
    // The setup timeout covers everything up to an acknowledged subscription.
    clearTimeout(stall)
    onReady?.()
    let buffer = ''
    for await (const chunk of res) {
      buffer += chunk.toString('utf8')
      if (buffer.length > 65_536) throw new Error('status stream')
      let cut
      while ((cut = buffer.indexOf('\n\n')) !== -1) {
        const line = buffer.slice(0, cut)
        buffer = buffer.slice(cut + 2)
        if (!line.startsWith('data: ')) continue
        let event
        try { event = statusEvent(JSON.parse(line.slice(6))) } catch { continue }
        if (event) yield event
      }
    }
  } finally {
    clearTimeout(stall)
    agent.destroy()
    socket.destroy()
  }
}

// Exactly the single byte 0x31. Raw bytes are compared so no decoding can widen what passes.
export const gateOpens = bytes => bytes.length === 1 && bytes[0] === 0x31

// Fixed tested runtime. A flag, preload or TLS override could reach the credential, so refuse first.
const runtimes = { node: ['24.22.3'], openssl: ['3.5.9'] }

export function runtimeSafe({ execArgv, env, versions } = process) {
  return execArgv.length === 0 && !Object.keys(env).some(key => /^(NODE_|OPENSSL_|SSL_CERT_)/.test(key)) &&
    runtimes.node.includes(versions.node) && runtimes.openssl.includes(versions.openssl)
}

// Supervisor contract: fd 3 is the inherited loopback listening socket, fd 4 carries the
// 64-hex local bearer digest and fd 5 the NEAR credential. Nothing secret is in args or env.
if (import.meta.main && process.argv[2] === 'status') {
  // The bearer arrives on stdin so it never appears in arguments or the environment.
  try {
    if (!runtimeSafe()) throw new Error()
    const bearer = readFileSync(0, 'utf8').trim()
    for await (const e of watchStatus({ bearer, onReady: () => process.stderr.write('subscribed\n') })) {
      const checks = e.checks ? ' ' + Object.entries({ ...e.checks, ...e.policy }).map(([k, v]) => k + '=' + v).join(' ') : ''
      process.stdout.write(e.dispatch + ' ' + e.stage + checks + '\n')
    }
  } catch {
    process.stderr.write('status unavailable\n')
    process.exitCode = 1
  }
} else if (import.meta.main) {
  try {
    if (!runtimeSafe()) throw new Error()
    installEvidencePolicy()
    const digest = readFileSync(4, 'ascii').trim()
    closeSync(4)
    const apiKey = readFileSync(5, 'utf8').trim()
    closeSync(5)
    if (!/^[A-Za-z0-9_.=-]{24,256}$/.test(apiKey)) throw new Error()
    // Authenticated catalog from the attested gateway, then each listed model proven before it is exposed.
    // A warm encrypted cache skips this; every request is still checked against current policy at dispatch.
    const catalog = await startupCatalog({ apiKey, discover: async () =>
      proveCatalog(await loadCatalog(verifiedClient(apiKey)), id => attest(verifiedClient(apiKey), id)) })
    if (!catalog.length) throw new Error('models')
    // The supervisor writes exactly one '1' on fd 6 after proving this listener, then closes it.
    if (!/^pipe:\[\d+\]$/.test(readlinkSync('/proc/self/fd/6'))) throw new Error('gate')
    const gate = new Promise((resolve, reject) => {
      const chunks = []
      let size = 0
      const stream = createReadStream(null, { fd: 6 })
      stream.on('data', chunk => { chunks.push(chunk); size += chunk.length; if (size > 1) stream.destroy(new Error('gate')) })
      stream.on('end', () => gateOpens(Buffer.concat(chunks)) ? resolve() : reject(new Error('gate')))
      stream.on('error', reject)
    })
    gate.catch(() => process.exit(1))
    const server = bridge(() => verifiedClient(apiKey), digest, { models: catalog, gate })
    server.on('error', () => process.exit(1))
    server.listen({ fd: 3, exclusive: true })
  } catch {
    process.exit(1)
  }
}
