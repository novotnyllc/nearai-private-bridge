import { createCipheriv, createDecipheriv, hkdfSync, randomBytes } from 'node:crypto'
import { readFileSync, renameSync, statSync, writeFileSync } from 'node:fs'
import { availableParallelism } from 'node:os'
import { dirname } from 'node:path'

// No fixed model: the authenticated catalog lists candidates, and each one is proven by attestation before
// it is exposed.
const ID = /^[A-Za-z0-9._-]{1,128}\/[A-Za-z0-9._-]{1,128}$/
const basename = id => id.slice(id.indexOf('/') + 1)
const modalities = list => Array.isArray(list) && list.length > 0 && new Set(list).size === list.length &&
  list.every(m => typeof m === 'string' && m.length > 0 && m.trim() === m)

function need(condition) {
  if (!condition) throw new Error('catalog')
}

// Exact full ID, or a bare name shared by no other served model, maps to a served full ID. Anything else is refused.
export function canonicalModel(id, models) {
  if (typeof id !== 'string') return undefined
  const ids = models.map(m => typeof m === 'string' ? m : m.id)
  if (ids.includes(id)) return id
  const bare = ids.filter(full => basename(full) === id)
  return bare.length === 1 ? bare[0] : undefined
}

// Fail closed on malformed entries or duplicate full IDs anywhere in the catalog. Only ready models with text input
// and text-only output are kept; a shared bare name stays servable by full ID and is refused as a bare name.
export function parseCatalog(text, previous = []) {
  const body = JSON.parse(text)
  need(body !== null && typeof body === 'object' && Array.isArray(body.data))
  // Only a complete list can prove a removal. Refuse unfamiliar pagination metadata.
  for (const [key, value] of Object.entries(body)) {
    if (key === 'data' || key === 'object') continue
    if (key === 'total' || key === 'total_count') need(value === body.data.length)
    else if (key === 'has_more') need(value === false)
    else need(['next', 'next_cursor', 'next_page', 'next_page_token'].includes(key) && value === null)
  }
  const ids = new Set(), models = []
  for (const entry of body.data) {
    need(entry !== null && typeof entry === 'object' && typeof entry.id === 'string' && ID.test(entry.id))
    need(!ids.has(entry.id))
    ids.add(entry.id)
    need(entry.is_ready === undefined || typeof entry.is_ready === 'boolean')
    const { input_modalities: input, output_modalities: output } = entry
    // A nested-only architecture is unsupported and cannot establish removal of a served route.
    if (input === undefined && output === undefined && !previous.includes(entry.id) &&
        modalities(entry.architecture?.input_modalities) && modalities(entry.architecture?.output_modalities)) continue
    need(modalities(input) && modalities(output))
    if (entry.is_ready === false || !input.includes('text') || output.length !== 1 || output[0] !== 'text') continue
    const model = { id: entry.id, object: 'model', owned_by: 'nearai' }
    if (Number.isInteger(entry.context_length) && entry.context_length > 0) model.context_length = entry.context_length
    models.push(Object.freeze(model))
  }
  return Object.freeze(models)
}

// Authenticated catalog from the attested, pinned gateway through the policy client.
export async function loadCatalog(client, previous) {
  return parseCatalog(await client.fetchModelCatalog(), previous)
}

// Exclude unsupported candidates, but never publish a transient omission or a failed revalidation.
export async function proveCatalog(models, prove, { concurrency = availableParallelism(), timeoutMs = 120_000,
  previous = [], statusOf = error => error?.status } = {}) {
  const cancel = new AbortController()
  const deadline = AbortSignal.any([cancel.signal, AbortSignal.timeout(timeoutMs)])
  const expired = new Promise(resolve => deadline.addEventListener('abort', resolve, { once: true }))
  const proven = new Set()
  let next = 0, failed
  async function worker() {
    while (next < models.length && !deadline.aborted) {
      const { id } = models[next++]
      try {
        await Promise.resolve().then(() => {
          deadline.throwIfAborted()
          return prove(id, deadline)
        })
        proven.add(id)
      } catch (error) {
        const status = statusOf(error)
        // Only an explicit missing route for a new candidate permits exclusion.
        if (status !== 404 || previous.includes(id)) {
          if (!failed || status === 429) failed = error
          cancel.abort()
        }
        if (error?.drained) await error.drained
      }
    }
  }
  // SDK proofs may ignore cancellation. Return the error now and keep the refresh shared until they settle.
  const drained = Promise.all(Array.from({ length: Math.min(concurrency, models.length) }, worker))
  await Promise.race([drained, expired])
  if (deadline.aborted) throw Object.assign(new Error('incomplete catalog', { cause: failed }), { drained })
  return Object.freeze(models.filter(m => proven.has(m.id)))
}

// Encrypted startup cache of the proven catalog, shared by disposable sessions for up to six hours.
// It stores only a timestamp and the filtered IDs with context lengths. Any read or write problem is a cache miss.
export const CATALOG_CACHE_PATH = '/run/nearai-catalog/models.enc'
export const CATALOG_CACHE_TTL_MS = 6 * 60 * 60 * 1000
const CACHE_MAX_BYTES = 256 * 1024
// A v1 snapshot may have silently dropped a throttled model.
const CACHE_INFO = 'nearai-private-bridge catalog cache v2'
const cacheKey = apiKey => Buffer.from(hkdfSync('sha256', apiKey, Buffer.alloc(0), CACHE_INFO, 32))

export function sealCatalog(models, apiKey, now = Date.now()) {
  const iv = randomBytes(12)
  const cipher = createCipheriv('aes-256-gcm', cacheKey(apiKey), iv)
  cipher.setAAD(Buffer.from(CACHE_INFO))
  const plain = JSON.stringify({ at: now, models: models.map(m => m.context_length ? { id: m.id, context_length: m.context_length } : { id: m.id }) })
  const sealed = Buffer.concat([cipher.update(plain, 'utf8'), cipher.final()])
  return Buffer.concat([iv, cipher.getAuthTag(), sealed]).toString('base64')
}

// Authenticated, unexpired, validated and non-empty, or undefined.
export function openCatalog(text, apiKey, now = Date.now()) {
  try {
    if (typeof text !== 'string' || text.length > CACHE_MAX_BYTES || !/^[A-Za-z0-9+/]+={0,2}\n?$/.test(text)) return undefined
    const raw = Buffer.from(text.trim(), 'base64')
    if (raw.length < 29) return undefined
    const decipher = createDecipheriv('aes-256-gcm', cacheKey(apiKey), raw.subarray(0, 12))
    decipher.setAAD(Buffer.from(CACHE_INFO))
    decipher.setAuthTag(raw.subarray(12, 28))
    const data = JSON.parse(Buffer.concat([decipher.update(raw.subarray(28)), decipher.final()]).toString('utf8'))
    if (!Number.isInteger(data?.at) || data.at > now || now - data.at >= CATALOG_CACHE_TTL_MS) return undefined
    if (!Array.isArray(data.models) || data.models.length === 0) return undefined
    const rows = data.models.map(m => {
      need(m !== null && typeof m === 'object' && Object.keys(m).every(k => k === 'id' || k === 'context_length'))
      need(m.context_length === undefined || (Number.isInteger(m.context_length) && m.context_length > 0))
      return { ...m, input_modalities: ['text'], output_modalities: ['text'] }
    })
    const models = parseCatalog(JSON.stringify({ data: rows }))
    return models.length === rows.length ? models : undefined
  } catch {
    return undefined
  }
}

export function readCachedCatalog(path, apiKey, now = Date.now()) {
  try {
    if (statSync(path).size > CACHE_MAX_BYTES) return undefined
    return openCatalog(readFileSync(path, 'utf8'), apiKey, now)
  } catch {
    return undefined
  }
}

// Only a proven, non-empty catalog is stored, and only in an existing private directory owned by this user.
export function writeCachedCatalog(path, models, apiKey, now = Date.now()) {
  try {
    if (!models.length) return false
    const dir = statSync(dirname(path))
    if (!dir.isDirectory() || (dir.mode & 0o777) !== 0o700 || dir.uid !== process.getuid()) return false
    const temp = path + '.' + randomBytes(8).toString('hex')
    const sealed = sealCatalog(models, apiKey, now) + '\n'
    if (sealed.length > CACHE_MAX_BYTES) return false
    writeFileSync(temp, sealed, { mode: 0o600, flag: 'wx' })
    renameSync(temp, path)
    return true
  } catch {
    return false
  }
}

// A warm cache skips discovery and proof; dispatch-time policy still checks every request.
export async function startupCatalog({ apiKey, discover, path = CATALOG_CACHE_PATH, now = Date.now }) {
  const cached = readCachedCatalog(path, apiKey, now())
  if (cached) return cached
  const models = await discover()
  writeCachedCatalog(path, models, apiKey, now())
  return models
}
