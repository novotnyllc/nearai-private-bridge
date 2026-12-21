import { createHash, createHmac, hkdfSync, randomBytes, timingSafeEqual } from 'node:crypto'
import { addAbortListener } from 'node:events'
import { closeSync, createReadStream, existsSync, readFileSync, readlinkSync, watch } from 'node:fs'
import { Agent, createServer, request as httpRequest } from 'node:http'
import { connect } from 'node:net'
import { dirname } from 'node:path'
import { setTimeout as sleep } from 'node:timers/promises'

import { getSdkError } from '@nearai/inference-sdk/node'
import { canonicalModel, loadCatalog, proveCatalog, startupCatalog, writeCachedCatalog, CATALOG_CACHE_PATH } from './catalog.mjs'
import { checkSignedChoice, replay, toVerifiedChat } from './chat.mjs'
import { PolicyInferenceClient, POLICY_OPTIONS } from './inference.mjs'
import { installEvidencePolicy, PolicyRefusal } from './transport.mjs'

const limit = 16 * 1024 * 1024
const observerLifetimeMs = 600_000
const receiptLifetimeMs = POLICY_OPTIONS.responseCacheTimeToLiveMs
export const defaultPort = 28142

function admission(capacity) {
  let reserved = 0, active = 0
  const queue = new Set()
  return {
    reserve() {
      if (reserved >= 2 * capacity) return false
      reserved++
      return true
    },
    async acquire(signal) {
      if (signal.aborted) return false
      if (active < capacity) {
        active++
        return true
      }
      const { promise, resolve } = Promise.withResolvers()
      queue.add(resolve)
      const listener = addAbortListener(signal, () => {
        if (queue.delete(resolve)) resolve(false)
      })
      try {
        return await promise
      } finally {
        listener[Symbol.dispose]()
      }
    },
    release(acquired) {
      reserved--
      if (!acquired) return
      const next = queue.values().next().value
      if (next) {
        queue.delete(next)
        next(true)
      } else active--
    }
  }
}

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

// RC1 marks even our own report and transport refusals as retryable request failures.
function refusalCode(error) {
  const seen = new Set()
  while (error instanceof Error && !seen.has(error)) {
    if (error instanceof PolicyRefusal) return error.code
    seen.add(error)
    error = error.cause
  }
}

export function upstreamStatus(error) {
  if (typeof error?.status === 'number') return error.status
  const failure = getSdkError(error)?.failure ?? (error?.name === 'ApiError' ? error.failure : undefined)
  if (failure?.code === 'api.http_status') return failure.details?.status
  if ((failure?.code === 'gpu.nras_request_failed' || failure?.code === 'gpu.jwks_request_failed') &&
      failure.details?.reason === 'http_status') return failure.details.status
}

const errorTypes = new Map([[400, 'invalid_request_error'], [401, 'authentication_error'], [402, 'payment_required'],
  [403, 'permission_error'], [404, 'not_found_error'], [413, 'request_too_large'], [422, 'api_error'],
  [429, 'rate_limit_error'], [503, 'overloaded_error']])

function retryAfterOf(error) {
  const headers = error?.headers
  const value = typeof headers?.get === 'function' ? headers.get('retry-after') : headers?.['retry-after']
  return typeof value === 'string' && /^\d{1,9}$/.test(value) ? value : undefined
}

// RC1 retains captured bytes for these lookup errors only. Never repeat the inference.
function pendingReceipt(error) {
  if (refusalCode(error)) return false
  const failure = error?.name === 'ApiError' ? error.failure : undefined
  if (failure?.code === 'api.completion_signature_unavailable') return true
  if (failure?.details?.resource !== 'completion_signature') return false
  if (failure.code === 'api.transport_failed') return error.retryable === true
  const status = failure.details.status
  return failure.code === 'api.http_status' && ([404, 408, 425, 429].includes(status) || (status >= 500 && status < 600))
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
      if (signal.aborted || !pendingReceipt(error)) throw error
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

// Only evidence fetches explicitly marked transient by RC1 can repeat before submission.
// The SDK shares pending verifications per model. A failed policy check always stops here.
async function checkBeforeSend(client, model, signal, retry = { baseMs: 500, maxMs: 8_000 }) {
  let delay = retry.baseMs
  for (;;) {
    signal.throwIfAborted()
    try {
      return await attest(client, model)
    } catch (error) {
      if (!isTransientEvidence(error) || upstreamStatus(error) === 429) throw error
      await sleep(delay, undefined, { signal })
      delay = Math.min(delay * 2, retry.maxMs)
    }
  }
}

const transientEvidence = new Set(['api.transport_failed', 'api.http_status', 'gpu.nras_request_failed',
  'gpu.jwks_request_failed', 'quote.collateral_unavailable'])
function isTransientEvidence(error) {
  if (refusalCode(error)) return false
  const sdk = getSdkError(error)
  return sdk?.retryable === true && transientEvidence.has(sdk.failure.code)
}

const safeFailures = new Set([...transientEvidence, 'gpu.attestation_rejected', 'quote.verification_failed',
  'api.completion_signature_unavailable', 'api.completion_not_found', 'api.invalid_response',
  'report_malformed', 'report_too_large', 'report_count', 'candidate_malformed', 'candidate_cpu_evidence',
  'candidate_gpu_evidence', 'candidate_cpu_measurement', 'candidate_unverified', 'candidate_policy',
  'candidate_set_mismatch', 'gateway_policy', 'evidence_expired', 'transport.redirect', 'transport.origin',
  'transport.unobserved_response', 'transport.multiple_requests', 'transport.timeout', 'transport.evidence_denied',
  'transport.response_too_large', 'transport.content_encoding'])

function failureReason(error, signal, timeout, upstream) {
  if (timeout.aborted) return 'timeout'
  if (signal.aborted) return 'cancelled'
  if (Number.isInteger(upstream) && upstream >= 400 && upstream <= 599) return 'http_' + upstream
  const code = refusalCode(error) ?? getSdkError(error)?.failure.code ?? error?.code
  return safeFailures.has(code) ? code.replaceAll('.', '_') : 'failed'
}

async function verifiedAnswer(entry, payload, signal, retry, hold) {
  const { client } = entry
  signal.throwIfAborted()
  await checkBeforeSend(client, payload.model, signal, retry)
  signal.throwIfAborted()
  hold.sent = true
  hold.phase = 'inference'
  // The single inference send. Nothing after this point repeats it.
  const sending = client.chat.completions.create(payload, { signal, maxRetries: 0 })
  // Handed to the SDK. This does not show that anything reached the network.
  hold.stage?.('sdk_submitted')
  const result = await sending
  hold.phase = 'completion'
  if (typeof result?.id !== 'string' || !result.id || result.model !== payload.model || result.choices?.length !== 1) throw new Error('model')
  if (entry.ids.has(result.id)) throw new Error('duplicate')
  entry.ids.add(result.id)
  try {
    signal.throwIfAborted()
    hold.phase = 'receipt'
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
  hold.phase = 'choice'
  let choice = result.choices[0]
  const calls = choice.message?.tool_calls ?? []
  const selected = payload.tool_choice
  // DeepSeek marks a single forced function call as "stop". Keep the signed original intact.
  if (selected?.type === 'function' && choice.finish_reason === 'stop' && calls.length === 1)
    choice = { ...choice, finish_reason: 'tool_calls' }
  checkSignedChoice(choice)
  // A length stop is safe only without tool calls, which could be cut off.
  if (!(['stop', 'tool_calls'].includes(choice.finish_reason) || (choice.finish_reason === 'length' && !calls.length)) ||
      choice.message?.role !== 'assistant' || choice.message.function_call ||
      !Array.isArray(calls) || (selected === 'none' && calls.length) ||
      (choice.finish_reason === 'stop' && (selected === 'required' || selected?.type === 'function') && !calls.length) ||
      (payload.parallel_tool_calls === false && calls.length > 1) ||
      calls.some(call => call.type !== 'function' || typeof call.id !== 'string' || typeof call.function?.arguments !== 'string' ||
        (selected?.type === 'function' && call.function.name !== selected.function.name) ||
        !payload.tools?.some(t => t.function.name === call.function.name))) throw new Error('tool')
  return { ...result, choices: [choice] }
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
  hold.work = work.catch(error => {
    pool.retire(entry)
    return error?.drained
  }).finally(() => pool.release(entry))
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

// Keep the production cache scope across process restarts. Standalone verifiers default to isolation.
// The local key hint never leaves this process, and the SDK still encrypts each request separately.
export function createVerifier(newClient, retry = { baseMs: 500, maxMs: 8_000 }, models, secret = randomBytes(32)) {
  if (!Array.isArray(models)) throw new Error('models')
  const pools = new Map(models.map(name => [name, clientPool(() => newClient(name))]))
  return async function verify(payload, signal, hold = {}, cacheKey) {
    const pool = pools.get(payload?.model)
    if (!pool || !Array.isArray(payload.messages) || 'cache_salt' in payload) throw new Error('model')
    const cache_salt = createHmac('sha256', secret).update(JSON.stringify([payload.model, cacheKey])).digest('base64url')
    const request = { ...payload, stream: false, cache_salt }
    return boundedAnswer(pool, request, signal, retry, hold)
  }
}

export async function discoverCatalog(newClient, previous) {
  const available = await loadCatalog(newClient(), previous)
  function discoveryStatus(error) {
    const status = upstreamStatus(error)
    const resource = getSdkError(error)?.failure?.details?.resource
    // A GPU or gateway 404 says nothing about model availability.
    if (status !== 404 || resource === 'model_metadata' || resource === 'model_attestation') return status
  }
  return proveCatalog(available, (id, signal) => previous?.includes(id)
    ? checkBeforeSend(newClient(), id, signal)
    : attest(newClient(), id), { previous, statusOf: discoveryStatus })
}

export function bridge(newClient, localKeyHash, { timeoutMs = 175_000, retry = { baseMs: 500, maxMs: 8_000 },
  models, port = defaultPort, gate, apiKey, discover, writeCatalog = writeCachedCatalog } = {}) {
  if (!/^[0-9a-f]{64}$/.test(localKeyHash)) throw new Error('missing access credential')
  if (!Number.isInteger(port) || port < 1024 || port > 65535 || port === 19347 || port === 19348) throw new Error('port')
  const host = '127.0.0.1:' + port
  const expected = Buffer.from(localKeyHash, 'hex')
  // Only an explicit, proven model list is served. There is no default model.
  if (!Array.isArray(models)) throw new Error('models')
  let entries = models.map(m => typeof m === 'string' ? { id: m, object: 'model', owned_by: 'nearai' } : m)
  let served = entries.map(m => m.id)
  // Bind prefix reuse to both credentials, independently of the encrypted catalog key.
  const scope = apiKey ? hkdfSync('sha256', apiKey, expected, 'nearai-private-bridge prompt scope v1', 32) : undefined
  let verify = createVerifier(newClient, retry, served, scope)
  let refreshing
  async function refresh() {
    const next = await discover(served)
    if (!next.length) throw new Error('empty catalog')
    const ids = next.map(m => m.id)
    // Commit the guest snapshot before publishing routes a supervisor restart would undo.
    if (apiKey && !writeCatalog(CATALOG_CACHE_PATH, next, apiKey)) throw new Error('catalog cache')
    // Keep admitted work on its original pool. A metadata-only change needs no new clients.
    if (ids.length !== served.length || ids.some(id => !served.includes(id)))
      verify = createVerifier(newClient, retry, ids, scope)
    entries = next
    served = ids
  }
  // One upload buffer each for an active request and its waiting counterpart.
  const capacity = Math.max(1, Math.floor(process.availableMemory() / (2 * limit)))
  const requests = admission(capacity)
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
  let retiring = false
  const server = createServer({ requestTimeout: 20_000, headersTimeout: 10_000 }, async (req, res) => {
    const hold = {}
    const fail = (status, retryAfter, reason, upstream) => {
      if (res.destroyed || res.headersSent || req.socket?.readableEnded) return
      const headers = { 'content-type': 'application/json', 'cache-control': 'no-store', connection: 'close' }
      if (retryAfter) headers['retry-after'] = retryAfter
      // Once inference may have been sent, the caller must not resend it.
      if (hold.sent) headers['x-should-retry'] = 'false'
      res.writeHead(status, headers)
      const message = reason ? 'NEAR AI request refused (' + reason + ')' : 'NEAR AI request refused'
      const type = errorTypes.get(upstream ?? status)
      const code = type === 'rate_limit_error' ? 'rate_limit_exceeded' : reason
      res.end(JSON.stringify({ error: { message, type, code, retryable: hold.sent ? false : undefined } }))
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
    if (gated) return fail(503, undefined, 'starting')
    const header = req.headers.authorization ?? ''
    const auth = createHash('sha256').update(header.slice(7)).digest()
    if (req.headers.host !== host || req.headers.origin !== undefined ||
        !header.startsWith('Bearer ') || !timingSafeEqual(auth, expected)) return fail(403)
    res.setHeader('connection', 'close')
    res.setHeader('cache-control', 'no-store')
    res.setHeader('content-type', 'application/json')
    if (req.method === 'GET' && req.url === '/v1/models') {
      if (discover && req.headers['cache-control'] === 'no-cache') {
        try {
          if (!refreshing) {
            refreshing = refresh()
            refreshing.catch(error => error?.drained).then(() => { refreshing = undefined })
          }
          await refreshing
        } catch (error) {
          const status = upstreamStatus(error) ?? upstreamStatus(error?.cause)
          const reason = error?.message === 'incomplete catalog' ? 'catalog_proof_incomplete'
            : error?.message === 'catalog cache' ? 'catalog_write_failed' : 'catalog_refresh_failed'
          return fail(status === 429 ? 429 : 503, retryAfterOf(error), reason)
        }
      }
      return res.end(JSON.stringify({ object: 'list', data: entries }))
    }
    if (req.method === 'GET' && req.url === '/v1/status') {
      if (retiring) {
        res.writeHead(200, { 'content-type': 'text/event-stream' })
        return res.end(moved)
      }
      if (observers.size >= capacity) return fail(503)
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
    if (!requests.reserve()) return fail(503, undefined, 'queue_full')
    // Upload and waiting count against the same deadline as verification.
    let acquired = false
    const controller = new AbortController()
    const timeout = AbortSignal.timeout(timeoutMs)
    const signal = AbortSignal.any([controller.signal, timeout])
    const delivered = Promise.withResolvers()
    const deadline = addAbortListener(timeout, () => {
      if (req.complete === false) req.destroy()
      if (res.headersSent && !res.writableFinished) res.destroy()
    })
    // A peer FIN can precede response close by a permit handoff. Body end alone is normal.
    const cancel = () => controller.abort()
    req.socket?.once('end', cancel)
    let closed = false
    res.once('finish', delivered.resolve)
    res.once('close', () => {
      closed = true
      delivered.resolve()
      controller.abort()
      // A disconnect before the reply finished is a cancellation, even after proof.
      hold.stage?.('cancelled')
    })
    try {
      // Drain before waiting so HTTP backpressure cannot hide a disconnected peer.
      const length = Number(req.headers['content-length'] ?? limit)
      if (length > limit) return fail(413, undefined, 'request_too_large')
      const bytes = Buffer.alloc(length)
      let size = 0
      for await (const chunk of req.iterator({ destroyOnReturn: false })) {
        if (size + chunk.length > length) return fail(413, undefined, 'request_too_large')
        bytes.set(chunk, size)
        size += chunk.length
      }
      const uploadedRoutes = served
      acquired = await requests.acquire(signal)
      if (!acquired) return fail(503, undefined, timeout.aborted ? 'queue_timeout' : 'queue_cancelled')
      signal.throwIfAborted()
      let body, payload
      try {
        body = JSON.parse(bytes.toString('utf8', 0, size))
        const model = canonicalModel(body?.model, uploadedRoutes)
        if (!model || (served !== uploadedRoutes && model !== canonicalModel(body.model, served)))
          return fail(400, undefined, 'invalid_request')
        body.model = model
        payload = toVerifiedChat(body, served, entries.find(m => m.id === body?.model)?.context_length)
      } catch {
        return fail(400, undefined, 'invalid_request')
      }
      // A random dispatch ID per request. Inbound IDs are never used.
      const dispatch = randomBytes(16).toString('hex')
      let ended = false
      hold.stage = (stage, checks, policy) => {
        if (ended) return
        ended = ['delivered', 'failed', 'cancelled'].includes(stage)
        publish(checks ? { dispatch, stage, checks, policy } : { dispatch, stage })
      }
      signal.throwIfAborted()
      hold.stage('checking')
      hold.phase = 'attestation'
      const answer = await verify(payload, signal, hold, body.prompt_cache_key)
      signal.throwIfAborted()
      // Policy the client enforces, kept apart from what the proof showed.
      hold.stage('verified', hold.checks, { e2ee: 'v4', modelKeyMode: 'ephemeral', ohttp: true })
      hold.phase = 'replay'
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
      const phase = hold.phase ?? 'upload'
      const reason = failureReason(error, signal, timeout, upstream)
      fail(status, status === 422 ? undefined : retryAfterOf(error), phase + '_' + reason, upstream)
    } finally {
      // Keep the reservation through both a slow write and uncancellable SDK work.
      if (!closed) await delivered.promise
      req.socket?.off('end', cancel)
      deadline[Symbol.dispose]()
      if (hold.work) await hold.work.catch(() => {})
      requests.release(acquired)
    }
  })
  // Existing chats stay on this guest. Status subscribers need the new guest's event stream.
  server.on('retire', () => {
    retiring = true
    for (const res of observers) res.end(moved)
    observers.clear()
  })
  return server
}

const moved = 'event: reconnect\ndata: {}\n\n'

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

// Only an explicit handoff from a proven listener authorizes another subscription.
// Each socket must pass a new challenge before it receives the bearer.
export async function* watchStatus(options = {}) {
  const setupMs = options.setupMs ?? 5_000
  let until, delay
  for (;;) {
    const remaining = until === undefined ? setupMs : until - performance.now()
    if (remaining <= 0) throw new Error('status handoff timeout')
    const result = yield* subscription(options, remaining)
    if (result === 'moved') {
      options.onGap?.()
      until = performance.now() + setupMs
      delay = 25
    } else if (result === 'busy' && until !== undefined) {
      // The retiring relay can still hold the last GET permit until its process exits.
      await sleep(Math.max(0, Math.min(delay, until - performance.now())), undefined, { signal: options.signal })
      delay *= 2
    } else if (result === 'busy') throw new Error('status 503')
    else return
  }
}

async function* subscription({ bearer, port = defaultPort, signal, onReady }, setupMs) {
  signal?.throwIfAborted()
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
    if (first.statusCode === 503) return 'busy'
    const proof = Buffer.from(String(first.headers['x-ocx-nearai-proof'] ?? ''), 'base64url')
    first.resume()
    await new Promise(resolve => { first.once('end', resolve); first.once('close', resolve) })
    const want = createHmac('sha256', createHash('sha256').update(bearer).digest()).update(challenge).digest()
    if (first.statusCode !== 403 || proof.length !== want.length || !timingSafeEqual(proof, want)) throw new Error('listener')
    await reusable
    if (socket.destroyed) throw new Error('listener closed')
    const res = await get(agent, port, '/v1/status', { authorization: 'Bearer ' + bearer, accept: 'text/event-stream' }, signal)
    if (res.statusCode === 503) return 'busy'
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
        if (line === moved.slice(0, -2)) return 'moved'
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
    for await (const e of watchStatus({ bearer, onReady: () => process.stderr.write('subscribed\n'),
      onGap: () => process.stderr.write('status gap, reconnecting\n') })) {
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
    const discover = previous => discoverCatalog(() => verifiedClient(apiKey), previous)
    const catalog = await startupCatalog({ apiKey, discover })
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
    const server = bridge(() => verifiedClient(apiKey), digest, { models: catalog, gate, apiKey, discover })
    // A guest can restart its verifier while draining. The marker outlives the process.
    const directory = dirname(CATALOG_CACHE_PATH)
    if (existsSync(directory)) {
      const retire = () => {
        if (existsSync(directory + '/draining')) {
          watcher.close()
          server.emit('retire')
        }
      }
      const watcher = watch(directory, retire)
      retire()
    }
    server.on('error', () => process.exit(1))
    server.listen({ fd: 3, exclusive: true })
  } catch {
    process.exit(1)
  }
}
