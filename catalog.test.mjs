import { test } from 'node:test'
import assert from 'node:assert/strict'
import { MODEL_IDS, canonicalModel, parseCatalog, loadCatalog } from './catalog.mjs'

const abliterated = 'deepseek-ai/DeepSeek-V4.1-Flash-1214-abliterated'
const regular = 'deepseek-ai/DeepSeek-V4.1-Flash-1214'
const live = { data: [
  { id: regular, context_length: 1048576, architecture: { inputModalities: ['text', 'image'] }, pricing: { prompt: '0.00000012' } },
  { id: abliterated, context_length: 1048576 },
  { id: 'deepseek-ai/DeepSeek-V4.1-Flash-1017-abliterated' }, { id: 'other-org/other-model' }] }

test('only the 1214 abliterated model is served, by full ID or exact basename', () => {
  assert.ok(Object.isFrozen(MODEL_IDS))
  assert.deepEqual(MODEL_IDS, [abliterated])
  assert.equal(canonicalModel(abliterated), abliterated)
  assert.equal(canonicalModel('DeepSeek-V4.1-Flash-1214-abliterated'), abliterated)
  for (const bad of [regular, 'DeepSeek-V4.1-Flash-1214', 'DeepSeek-V4.1-Flash-1017-abliterated', 'deepseek-ai/DeepSeek-V4.1-Flash-1017-abliterated',
    'deepseek-ai/DeepSeek-V4.1-Flash-1017', 'deepseek-ai/DeepSeek-V4.1-Flash', 'DeepSeek-V4.1-Flash', 'deepseek-ai/DeepSeek-V4.1-Flash-latest',
    'other/DeepSeek-V4.1-Flash-1214-abliterated', abliterated.toLowerCase(), abliterated + ' ', '', undefined, 1])
    assert.equal(canonicalModel(bad), undefined)
})

test('the catalog projects only the abliterated model and refuses missing, duplicate or colliding entries', () => {
  const models = parseCatalog(JSON.stringify(live))
  assert.deepEqual(models, [{ id: abliterated, object: 'model', owned_by: 'nearai', context_length: 1048576 }])
  assert.ok(Object.isFrozen(models) && Object.isFrozen(models[0]))
  for (const bad of [{ data: [live.data[0]] }, { data: [live.data[0], live.data[2]] }, { data: 'x' }, {}, null,
    { data: [...live.data, { id: abliterated }] },
    { data: [...live.data, { id: 'other/DeepSeek-V4.1-Flash-1214-abliterated' }] },
    { data: [...live.data, { id: 'other/DeepSeek-V4.1-Flash-1214' }] },
    { data: [...live.data, { id: 'no-slash' }] }, { data: [...live.data, { id: 'a/b c' }] }, { data: [...live.data, null] }])
    assert.throws(() => parseCatalog(JSON.stringify(bad)))
  assert.throws(() => parseCatalog('not json'))
})

test('loading uses one unauthenticated GET without redirects, a timeout and a size cap', async () => {
  const seen = []
  const fetch = async (url, init) => { seen.push({ url, init }); return Response.json(live) }
  assert.equal((await loadCatalog({ fetch })).length, 1)
  assert.equal(seen[0].url, 'https://cloud-api.near.ai/v1/models')
  assert.equal(seen[0].init.method, 'GET')
  assert.equal(seen[0].init.redirect, 'error')
  assert.equal(seen[0].init.credentials, 'omit')
  assert.equal(seen[0].init.headers.authorization, undefined)
  assert.ok(seen[0].init.signal instanceof AbortSignal)
  await assert.rejects(loadCatalog({ fetch: async () => new Response('{}', { status: 503 }) }))
  const huge = JSON.stringify({ data: live.data, pad: 'x'.repeat(8 * 1024 * 1024) })
  await assert.rejects(loadCatalog({ fetch: async () => new Response(huge) }))
})
