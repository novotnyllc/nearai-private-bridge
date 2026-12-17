import { test } from 'node:test'
import assert from 'node:assert/strict'
import { canonicalModel, parseCatalog, loadCatalog, proveCatalog } from './catalog.mjs'

const a = 'org-a/Model-A', b = 'org-b/Model-B-abliterated'
const live = { data: [
  { id: a, context_length: 1048576, input_modalities: ['text', 'image'], output_modalities: ['text'], architecture: 'transformer', pricing: { prompt: '1' } },
  { id: b, input_modalities: ['text'], output_modalities: ['text'] },
  { id: 'org-c/Not-Ready', is_ready: false, input_modalities: ['text'], output_modalities: ['text'] },
  { id: 'org-d/Image-Only', input_modalities: ['image'], output_modalities: ['image'] },
  { id: 'org-e/Embed', input_modalities: ['text'], output_modalities: ['embedding'] },
  { id: 'org-f/Nested', architecture: { input_modalities: ['text'], output_modalities: ['text'] } },
  { id: 'org-g/Mixed-Out', input_modalities: ['text'], output_modalities: ['text', 'image'] }] }

test('the catalog is dynamic, skips not-ready and non-text models and projects only honoured metadata', () => {
  const models = parseCatalog(JSON.stringify(live))
  assert.deepEqual(models, [{ id: a, object: 'model', owned_by: 'nearai', context_length: 1048576 }, { id: b, object: 'model', owned_by: 'nearai' }])
  assert.ok(Object.isFrozen(models) && Object.isFrozen(models[0]))
  assert.deepEqual(parseCatalog(JSON.stringify({ data: [] })), [])
})

test('malformed, duplicate and colliding catalogs fail closed', () => {
  for (const bad of [{ data: 'x' }, {}, null, { data: [...live.data, { id: a }] },
    { data: [...live.data, { id: 'org-c/Not-Ready' }] },
    { data: [...live.data, { id: 'no-slash' }] }, { data: [...live.data, { id: 'a/b c' }] }, { data: [...live.data, null] }, { data: [{ id: 1 }] }])
    assert.throws(() => parseCatalog(JSON.stringify(bad)))
  assert.throws(() => parseCatalog('not json'))
})

test('canonical names are the exact full ID or its bare name among served models only', () => {
  const served = parseCatalog(JSON.stringify(live))
  assert.equal(canonicalModel(a, served), a)
  assert.equal(canonicalModel('Model-B-abliterated', served), b)
  for (const bad of ['org-c/Not-Ready', 'Not-Ready', 'Model-B', 'org-a/model-a', 'other/Model-A', a + ' ', '', undefined, 1])
    assert.equal(canonicalModel(bad, served), undefined)
})

test('loading parses the authenticated catalog from the policy client', async () => {
  assert.deepEqual((await loadCatalog({ fetchModelCatalog: async () => JSON.stringify(live) })).map(m => m.id), [a, b])
  await assert.rejects(loadCatalog({ fetchModelCatalog: async () => '{' }))
  await assert.rejects(loadCatalog({ fetchModelCatalog: async () => { throw new Error('refused') } }))
})

test('only proven models are exposed, in catalog order, with bounded parallelism and an overall deadline', async () => {
  const models = ['o/1', 'o/2', 'o/3', 'o/4', 'o/5'].map(id => ({ id }))
  let inFlight = 0, peak = 0
  const proven = await proveCatalog(models, async id => {
    inFlight++; peak = Math.max(peak, inFlight)
    await new Promise(r => setTimeout(r, id === 'o/1' ? 30 : 5))
    inFlight--
    if (id === 'o/3') throw new Error('attestation')
  }, { concurrency: 2 })
  assert.deepEqual(proven.map(m => m.id), ['o/1', 'o/2', 'o/4', 'o/5'])
  assert.equal(peak, 2)
  const slow = await proveCatalog(models, id => id === 'o/1' ? new Promise(() => {}) : undefined, { concurrency: 1, timeoutMs: 50 })
  assert.deepEqual(slow, [])
  const sync = await proveCatalog(models, id => { if (id !== 'o/2') throw new Error('x') })
  assert.deepEqual(sync.map(m => m.id), ['o/2'])
})

test('a shared bare name keeps both models by full ID and refuses the bare name', () => {
  const twin = 'other/Model-A'
  const served = parseCatalog(JSON.stringify({ data: [...live.data, { id: twin, input_modalities: ['text'], output_modalities: ['text'] },
    { id: 'skip/Model-B-abliterated', input_modalities: ['text'], output_modalities: ['embedding'] }] }))
  assert.deepEqual(served.map(m => m.id), [a, b, twin])
  assert.equal(canonicalModel(a, served), a)
  assert.equal(canonicalModel(twin, served), twin)
  assert.equal(canonicalModel('Model-A', served), undefined)
  assert.equal(canonicalModel('Model-B-abliterated', served), b)
})

import { mkdtempSync, chmodSync, writeFileSync as writeTest, readFileSync as readTest, existsSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { sealCatalog, openCatalog, readCachedCatalog, writeCachedCatalog, startupCatalog, CATALOG_CACHE_TTL_MS } from './catalog.mjs'

const key = 'synthetic-key-not-real-0123456789abcdef'
const proven = parseCatalog(JSON.stringify(live))
const privateDir = () => { const d = mkdtempSync(join(tmpdir(), 'cat-')); chmodSync(d, 0o700); return d }

test('the encrypted cache round-trips only IDs and context lengths', () => {
  const sealed = sealCatalog(proven, key, 1000)
  assert.match(sealed, /^[A-Za-z0-9+/]+={0,2}$/)
  assert.ok(!Buffer.from(sealed, 'base64').toString('latin1').includes('Model-A'))
  assert.deepEqual(openCatalog(sealed, key, 2000), proven)
  assert.notEqual(sealCatalog(proven, key, 1000), sealed)
})

test('wrong key, tampering, corruption, expiry, future dates and empty data are cache misses', () => {
  const sealed = sealCatalog(proven, key, 1000)
  const raw = Buffer.from(sealed, 'base64'); raw[raw.length - 1] ^= 1
  for (const [text, k, now] of [[sealed, key + 'x', 2000], [raw.toString('base64'), key, 2000], ['%%%', key, 2000], ['', key, 2000],
    [sealed, key, 1000 + CATALOG_CACHE_TTL_MS], [sealed, key, 999], [sealCatalog([], key, 1000), key, 2000], ['A'.repeat(300 * 1024), key, 2000]])
    assert.equal(openCatalog(text, k, now), undefined)
})

test('writes need a private owned directory and never store an empty catalog; reads fail soft', () => {
  const dir = privateDir(), path = join(dir, 'models.enc')
  assert.equal(readCachedCatalog(path, key), undefined)
  assert.equal(writeCachedCatalog(path, [], key), false)
  assert.equal(existsSync(path), false)
  assert.equal(writeCachedCatalog(path, proven, key), true)
  assert.deepEqual(readCachedCatalog(path, key), proven)
  assert.ok(readTest(path, 'utf8').length <= 256 * 1024)
  writeTest(path, 'corrupt')
  assert.equal(readCachedCatalog(path, key), undefined)
  const open = mkdtempSync(join(tmpdir(), 'cat-')); chmodSync(open, 0o755)
  assert.equal(writeCachedCatalog(join(open, 'models.enc'), proven, key), false)
  assert.equal(writeCachedCatalog(join(dir, 'missing', 'models.enc'), proven, key), false)
})

test('a warm cache skips discovery and proof; a miss discovers once and stores the result', async () => {
  const path = join(privateDir(), 'models.enc')
  let calls = 0
  const discover = async () => { calls++; return proven }
  assert.deepEqual(await startupCatalog({ apiKey: key, discover, path }), proven)
  assert.equal(calls, 1)
  assert.deepEqual(await startupCatalog({ apiKey: key, discover, path }), proven)
  assert.equal(calls, 1)
  const later = () => Date.now() + CATALOG_CACHE_TTL_MS
  await startupCatalog({ apiKey: key, discover, path, now: later })
  assert.equal(calls, 2)
  let failing = 0
  const empty = join(privateDir(), 'models.enc')
  assert.deepEqual(await startupCatalog({ apiKey: key, discover: async () => { failing++; return [] }, path: empty }), [])
  await startupCatalog({ apiKey: key, discover: async () => { failing++; return [] }, path: empty })
  assert.equal(failing, 2)
  await assert.rejects(startupCatalog({ apiKey: key, discover: async () => { throw new Error('transient') }, path: empty }))
  assert.equal(existsSync(empty), false)
})
