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

test('malformed metadata cannot switch a bare alias to another model', async () => {
  const twin = { ...live.data[0], id: 'other/Model-A' }
  const load = row => loadCatalog({ fetchModelCatalog: () => JSON.stringify({ data: [row, twin] }) }, [a])
  for (const field of ['input_modalities', 'output_modalities']) {
    for (const value of [undefined, null, [], 'text', ['text', false], [''], [' text'], ['text', 'text']])
      await assert.rejects(load({ ...live.data[0], [field]: value }), /catalog/)
  }
  for (const is_ready of ['false', null, 0])
    await assert.rejects(load({ ...live.data[0], is_ready }), /catalog/)
  await assert.rejects(load({ id: a }), /catalog/)
  await assert.rejects(load({ ...live.data[5], id: a }), /catalog/)
  assert.deepEqual((await load({ ...live.data[0], is_ready: true })).map(m => m.id), [a, twin.id])
  assert.deepEqual((await load({ ...live.data[0], is_ready: false })).map(m => m.id), [twin.id])
})

test('a partial page cannot establish a model removal', () => {
  const data = [live.data[0]]
  for (const page of [{ has_more: true }, { has_more: 'false' }, { next: 'url' }, { next_cursor: 'more' },
    { next_page_token: 'more' }, { pagination: { next: 'url' } }, { total: 2 }, { total_count: 0 },
    { has_more: false, next_cursor: 'more' }])
    assert.throws(() => parseCatalog(JSON.stringify({ data, ...page })), /catalog/)
  const complete = { data, object: 'list', has_more: false, next_cursor: null, total: 1 }
  assert.deepEqual(parseCatalog(JSON.stringify(complete)).map(m => m.id), [a])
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
    if (id === 'o/3') throw { status: 404 }
  }, { concurrency: 2 })
  assert.deepEqual(proven.map(m => m.id), ['o/1', 'o/2', 'o/4', 'o/5'])
  assert.equal(peak, 2)
  const held = Promise.withResolvers()
  await assert.rejects(proveCatalog(models, id => id === 'o/2' ? held.promise : undefined,
    { concurrency: 1, timeoutMs: 50 }), /incomplete catalog/)
  held.resolve()
  const sync = await proveCatalog(models, id => { if (id !== 'o/2') throw { status: 404 } })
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
  assert.equal(writeCachedCatalog(path, Array(10000).fill(proven[0]), key), false)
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

test('refresh separates removals from failed revalidation', async () => {
  const models = [{ id: a }, { id: b }]
  const prove = id => { if (id === b) throw { status: 404 } }
  await assert.rejects(proveCatalog(models, prove, { previous: [a, b] }), /incomplete catalog/)
  assert.deepEqual(await proveCatalog(models, prove, { previous: [a] }), [{ id: a }])
  assert.deepEqual(await proveCatalog([{ id: a }], prove, { previous: [a, b] }), [{ id: a }])
})

test('a cold throttle or transient proof failure never seals a partial catalog and the next start recovers', async () => {
  const path = join(privateDir(), 'models.enc')
  let failure
  const start = () => startupCatalog({ path, apiKey: key, discover: () => proveCatalog(proven, id => {
    if (id === b && failure) throw failure
  }, { concurrency: 1 }) })
  for (failure of [{ status: 429 }, { status: 503 }, { retryable: true }, new Error('unknown'), { code: 'candidate_unverified' }]) {
    await assert.rejects(start(), error => error.message === 'incomplete catalog' && error.cause === failure)
    assert.equal(existsSync(path), false)
    await assert.rejects(proveCatalog(proven, id => { if (id === b) throw failure }, { previous: [a] }),
      /incomplete catalog/)
  }
  failure = undefined
  assert.deepEqual(await start(), proven)
  assert.deepEqual(readCachedCatalog(path, key), proven)
})

test('a confirmed throttle wins over simultaneous transient failures and exposes pending cleanup', async () => {
  const peer = Promise.withResolvers()
  const throttle = { status: 429 }
  let incomplete
  await assert.rejects(proveCatalog([...proven, { id: 'org/peer' }], async id => {
    if (id === a) throw { status: 503 }
    if (id === b) throw throttle
    return peer.promise
  }, { concurrency: 3 }), error => {
    incomplete = error
    return error.cause === throttle
  })
  peer.reject(new Error('late refusal'))
  await incomplete.drained
})

test('a proof queued behind a successful peer does not start after a simultaneous throttle', async () => {
  const calls = []
  await assert.rejects(proveCatalog([...proven, { id: 'org/next' }], id => {
    calls.push(id)
    if (id === b) throw { status: 429 }
  }, { concurrency: 2 }), /incomplete catalog/)
  assert.deepEqual(calls, [a, b])
})
