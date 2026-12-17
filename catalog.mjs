import { createCipheriv, createDecipheriv, hkdfSync, randomBytes, randomUUID } from 'node:crypto'
import { readFileSync, renameSync, statSync, writeFileSync } from 'node:fs'
import { dirname } from 'node:path'

// No fixed model: the authenticated catalog lists candidates, and each one is proven by attestation before
// it is exposed.
const ID = /^[A-Za-z0-9._-]{1,128}\/[A-Za-z0-9._-]{1,128}$/
const basename = id => id.slice(id.indexOf('/') + 1)
const textOnly = list => Array.isArray(list) && list.length === 1 && list[0] === 'text'
const takesText = list => Array.isArray(list) && list.includes('text') && list.every(m => typeof m === 'string')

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
export function parseCatalog(text) {
  const body = JSON.parse(text)
  need(body !== null && typeof body === 'object' && Array.isArray(body.data))
  const ids = new Set(), models = []
  for (const entry of body.data) {
    need(entry !== null && typeof entry === 'object' && typeof entry.id === 'string' && ID.test(entry.id))
    need(!ids.has(entry.id))
    ids.add(entry.id)
    if (entry.is_ready === false || !takesText(entry.input_modalities) || !textOnly(entry.output_modalities)) continue
    const model = { id: entry.id, object: 'model', owned_by: 'nearai' }
    if (Number.isInteger(entry.context_length) && entry.context_length > 0) model.context_length = entry.context_length
    models.push(Object.freeze(model))
  }
  return Object.freeze(models)
}

// Authenticated catalog from the attested, pinned gateway through the policy client.
export async function loadCatalog(client) {
  return parseCatalog(await client.fetchModelCatalog())
}

// Prove each candidate with a bounded number in flight and one overall deadline. A model whose proof fails or
// does not finish in time is skipped; nothing falls back to another model and no prompt is sent.
export async function proveCatalog(models, prove, { concurrency = 2, timeoutMs = 120_000 } = {}) {
  const deadline = AbortSignal.timeout(timeoutMs)
  const expired = new Promise(resolve => deadline.addEventListener('abort', resolve, { once: true }))
  const proven = new Set()
  let next = 0
  async function worker() {
    while (next < models.length && !deadline.aborted) {
      const { id } = models[next++]
      const done = Symbol(randomUUID())
      const result = await Promise.race([Promise.resolve().then(() => prove(id, deadline)).then(() => done, () => undefined), expired])
      if (result === done && !deadline.aborted) proven.add(id)
    }
  }
  await Promise.all(Array.from({ length: Math.min(concurrency, models.length) }, worker))
  return Object.freeze(models.filter(m => proven.has(m.id)))
}

// Encrypted startup cache of the proven catalog, shared by disposable sessions for up to six hours.
// It stores only a timestamp and the filtered IDs with context lengths. Any read or write problem is a cache miss.
export const CATALOG_CACHE_PATH = '/run/nearai-catalog/models.enc'
export const CATALOG_CACHE_TTL_MS = 6 * 60 * 60 * 1000
const CACHE_MAX_BYTES = 256 * 1024
const CACHE_INFO = 'nearai-private-bridge catalog cache v1'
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
    writeFileSync(temp, sealCatalog(models, apiKey, now) + '\n', { mode: 0o600, flag: 'wx' })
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
