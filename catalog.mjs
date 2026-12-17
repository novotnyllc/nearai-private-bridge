import { readCapped } from './inference.mjs'

// The only model this service serves, by exact full ID.
export const MODEL_IDS = Object.freeze(['deepseek-ai/DeepSeek-V4.1-Flash-1214-abliterated'])
const CATALOG_URL = 'https://cloud-api.near.ai/v1/models'
const MAX_CATALOG_BYTES = 8 * 1024 * 1024
const basename = id => id.slice(id.indexOf('/') + 1)

function need(condition) {
  if (!condition) throw new Error('catalog')
}

// Exact full ID, or its bare name, maps to the full ID. Anything else is refused.
export function canonicalModel(id) {
  if (typeof id !== 'string') return undefined
  return MODEL_IDS.find(full => full === id || basename(full) === id)
}

// Fail closed on malformed, duplicate or basename-colliding entries, and require the served model.
// Only metadata the service actually honours is projected.
export function parseCatalog(text) {
  const body = JSON.parse(text)
  need(body !== null && typeof body === 'object' && Array.isArray(body.data))
  const ids = new Set(), names = new Set(), found = new Map()
  for (const entry of body.data) {
    need(entry !== null && typeof entry === 'object' && typeof entry.id === 'string' &&
      /^[A-Za-z0-9._-]{1,128}\/[A-Za-z0-9._-]{1,128}$/.test(entry.id))
    const name = basename(entry.id)
    need(!ids.has(entry.id) && !names.has(name))
    ids.add(entry.id)
    names.add(name)
    if (MODEL_IDS.includes(entry.id)) {
      const model = { id: entry.id, object: 'model', owned_by: 'nearai' }
      if (Number.isInteger(entry.context_length) && entry.context_length > 0) model.context_length = entry.context_length
      found.set(entry.id, Object.freeze(model))
    }
  }
  need(found.size === MODEL_IDS.length)
  return Object.freeze(MODEL_IDS.map(id => found.get(id)))
}

// Unauthenticated public catalog through the installed evidence fetch policy.
export async function loadCatalog({ fetch = globalThis.fetch, timeoutMs = 15_000 } = {}) {
  const response = await fetch(CATALOG_URL, { method: 'GET', redirect: 'error', credentials: 'omit',
    headers: { accept: 'application/json' }, signal: AbortSignal.timeout(timeoutMs) })
  if (!response.ok) {
    await response.body?.cancel()
    throw new Error('catalog')
  }
  return parseCatalog((await readCapped(response, MAX_CATALOG_BYTES)).toString('utf8'))
}
