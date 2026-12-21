import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { createHash } from 'node:crypto'
import { copyFileSync, existsSync, mkdtempSync, readdirSync, readFileSync, writeFileSync } from 'node:fs'
import { connect } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'

// Stand-in bridge with the same fd and challenge contract as bridge.mjs, without the live catalog.
const fakeBridge = `import { closeSync, createReadStream, existsSync, readFileSync, readlinkSync, writeFileSync } from 'node:fs'
import { createHash, createHmac } from 'node:crypto'
import { createServer } from 'node:http'
const digest = readFileSync(4, 'ascii').trim(); closeSync(4)
const secret = readFileSync(5, 'utf8').trim(); closeSync(5)
const n = existsSync('seen.json') ? JSON.parse(readFileSync('seen.json', 'utf8')).length : 0
const seen = n ? JSON.parse(readFileSync('seen.json', 'utf8')) : []
const authFd = readlinkSync('/proc/self/fd/6')
let auth = ''
createReadStream(null, { fd: 6 }).on('data', d => { auth += d }).on('end', () => writeFileSync('auth-' + process.pid, auth))
seen.push({ authFd, digest, secretSha: createHash('sha256').update(secret).digest('hex'), argv: process.argv.slice(2), env: Object.keys(process.env).sort(), pid: process.pid, ppid: process.ppid })
writeFileSync('seen.json', JSON.stringify(seen))
if (existsSync('exit-before-listen')) process.exit(1)
const key = existsSync('bad-proof') || (existsSync('fail-reproof') && seen.length > 1) ? Buffer.alloc(32) : Buffer.from(digest, 'hex')
if (existsSync('hang-reproof') && seen.length > 1) process.on('SIGTERM', () => {})
const server = createServer((req, res) => {
  if (req.headers['x-ocx-nearai-challenge']) writeFileSync('challenge-' + process.pid, auth)
  if (existsSync('hang-reproof') && seen.length > 1) return // accept and never answer
  res.setHeader('x-ocx-nearai-proof', createHmac('sha256', key).update(req.headers['x-ocx-nearai-challenge']).digest('base64url'))
  res.writeHead(existsSync('status-200') ? 200 : 403).end()
  if ((existsSync('exit-once') && seen.length === 1) || existsSync('always-exit')) setTimeout(() => process.exit(0), 50)
})
server.listen({ fd: 3 })
`

const digest = createHash('sha256').update('synthetic-local-bearer').digest('hex')
const secret = 'synthetic-test-key-not-real-0123456789'

// Wait until the previous supervisor has released the fixed port.
async function portFree() {
  for (let i = 0; i < 200; i++) {
    const open = await new Promise(r => { const s = connect(28142, '127.0.0.1'); s.on('connect', () => { s.destroy(); r(true) }); s.on('error', () => r(false)) })
    if (!open) return
    await new Promise(r => setTimeout(r, 25))
  }
  throw new Error('port busy')
}

function launch({ digestText = digest, secretFromFile = false, namedFifo = false, isolated = true, flags = [] } = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'launcher-'))
  copyFileSync(new URL('./launcher-linux.py', import.meta.url), join(dir, 'launcher-linux.py'))
  writeFileSync(join(dir, 'bridge.mjs'), fakeBridge)
  for (const flag of flags) writeFileSync(join(dir, flag), '')
  writeFileSync(join(dir, 'digest'), digestText)
  writeFileSync(join(dir, 'secret-file'), secret)
  // A shell pipeline gives fd 5 a real anonymous pipe; Node's own stdio pipes are sockets.
  const py = isolated ? 'python3 -I' : 'python3'
  const command = secretFromFile ? `exec ${py} launcher-linux.py 4<digest 5<secret-file 0</dev/null`
    : namedFifo ? `mkfifo fifo && (cat secret-file > fifo &) && exec ${py} launcher-linux.py 4<digest 5<fifo 0</dev/null`
    : `cat secret-file | ${py} launcher-linux.py 4<digest 5<&0 0</dev/null`
  const child = spawn('sh', ['-c', command], { cwd: dir, stdio: ['ignore', 'pipe', 'ignore'], detached: true })
  let out = ''
  child.stdout.on('data', d => { out += d })
  const exited = new Promise(resolve => child.on('exit', code => resolve(code)))
  const ready = async () => { for (let i = 0; i < 200 && !out.includes('ready'); i++) await new Promise(r => setTimeout(r, 25)); return out.includes('ready') }
  return { dir, child, exited, ready, out: () => out }
}

test('releases only after the HMAC proof and passes secrets on fds 4 and 5 with a clean environment', async () => {
  const l = launch()
  assert.equal(await l.ready(), true)
  const [seen] = JSON.parse(readFileSync(join(l.dir, 'seen.json'), 'utf8'))
  assert.equal(seen.digest, digest)
  assert.equal(seen.secretSha, createHash('sha256').update(secret).digest('hex'))
  assert.deepEqual(seen.argv, [])
  assert.deepEqual(seen.env, ['NO_PROXY', 'PATH'])
  process.kill(-l.child.pid)
  await l.exited
})

test('keeps the bound socket across a bridge restart and verifies again', async () => {
  await portFree()
  const l = launch({ flags: ['exit-once'] })
  assert.equal(await l.ready(), true)
  for (let i = 0; i < 200 && JSON.parse(readFileSync(join(l.dir, 'seen.json'), 'utf8')).length < 2; i++) await new Promise(r => setTimeout(r, 25))
  assert.equal(JSON.parse(readFileSync(join(l.dir, 'seen.json'), 'utf8')).length, 2)
  assert.equal(l.out().match(/ready/g).length, 1)
  process.kill(-l.child.pid)
  await l.exited
})

test('a failed cold discovery releases the supervisor without waiting for a dead verifier', async () => {
  await portFree()
  const l = launch({ flags: ['exit-before-listen'] })
  const guard = setTimeout(() => process.kill(-l.child.pid), 5000)
  try {
    assert.equal(await l.exited, 1)
    assert.equal(l.out(), '')
    await portFree()
  } finally {
    clearTimeout(guard)
  }
})

test('refuses a wrong proof, a non-pipe secret and a malformed digest without releasing', async () => {
  for (const options of [{ flags: ['bad-proof'] }, { flags: ['status-200'] }, { namedFifo: true }, { isolated: false }, { secretFromFile: true }, { digestText: 'abc' }, { digestText: digest.toUpperCase() }]) {
    await portFree()
    const l = launch(options)
    assert.equal(await l.exited, 1)
    assert.equal(l.out(), '')
  }
})

test('provider settings use live loopback discovery with no seeded models', () => {
  const settings = JSON.parse(readFileSync(new URL('./ocx-settings.json', import.meta.url), 'utf8'))
  assert.deepEqual(settings, { name: 'nearai', setDefault: false, provider: { adapter: 'openai-chat', authMode: 'key',
    baseUrl: 'http://127.0.0.1:28142/v1', allowPrivateNetwork: true, proxy: 'direct', liveModels: true, aliasTemplate: '{modelBasename}' } })
})

test('SIGTERM stops and reaps the bridge before the supervisor exits and frees the port', async () => {
  await portFree()
  const l = launch()
  assert.equal(await l.ready(), true)
  const [seen] = JSON.parse(readFileSync(join(l.dir, 'seen.json'), 'utf8'))
  process.kill(seen.ppid, 'SIGTERM')
  assert.equal(await l.exited, 0)
  assert.throws(() => process.kill(seen.pid, 0), { code: 'ESRCH' })
  await portFree()
})

function seenCount(dir) { return existsSync(join(dir, 'seen.json')) ? JSON.parse(readFileSync(join(dir, 'seen.json'), 'utf8')).length : 0 }
const alive = (pid) => { try { process.kill(pid, 0); return true } catch { return false } }
async function until(f) { for (let i = 0; i < 400 && !f(); i++) await new Promise(r => setTimeout(r, 25)); return f() }

for (const [label, flags, runs] of [['a failed re-proof', ['exit-once', 'fail-reproof'], 2], ['exhausted restarts', ['always-exit'], 5]]) {
  test('after ready, ' + label + ' keeps the port reserved with no bridge, reports unavailable and stops cleanly', async () => {
    await portFree()
    const l = launch({ flags })
    assert.equal(await l.ready(), true)
    assert.equal(await until(() => l.out().includes('unavailable')), true)
    assert.equal(l.out(), 'ready\nunavailable\n')
    const seen = JSON.parse(readFileSync(join(l.dir, 'seen.json'), 'utf8'))
    assert.equal(seen.length, runs)
    await new Promise(r => setTimeout(r, 300))
    assert.equal(seenCount(l.dir), runs) // no restart loop
    for (const s of seen) assert.equal(alive(s.pid), false) // every bridge reaped
    const bound = await new Promise(r => { const s = connect(28142, '127.0.0.1'); s.on('connect', () => { s.destroy(); r(true) }); s.on('error', () => r(false)) })
    assert.equal(bound, true) // fd 3 still holds the port
    process.kill(seen[0].ppid, 'SIGTERM')
    assert.equal(await l.exited, 1)
    await portFree()
  })
}

test('SIGTERM during a half-open re-proof stops promptly and reaps a bridge that ignores SIGTERM', async () => {
  await portFree()
  const l = launch({ flags: ['exit-once', 'hang-reproof'] })
  assert.equal(await l.ready(), true)
  assert.equal(await until(() => seenCount(l.dir) === 2), true)
  await new Promise(r => setTimeout(r, 300))
  const seen = JSON.parse(readFileSync(join(l.dir, 'seen.json'), 'utf8'))
  const started = Date.now()
  process.kill(seen[0].ppid, 'SIGTERM')
  assert.equal(await l.exited, 0)
  assert.ok(Date.now() - started < 3000, 'stop took ' + (Date.now() - started) + ' ms')
  assert.equal(alive(seen[1].pid), false)
  await portFree()
})

const files = (dir, prefix) => readdirSync(dir).filter(f => f.startsWith(prefix)).map(f => readFileSync(join(dir, f), 'utf8'))

test('fd 6 authorizes each bridge with one byte only after its proof', async () => {
  await portFree()
  const l = launch({ flags: ['exit-once'] })
  assert.equal(await l.ready(), true)
  assert.equal(await until(() => files(l.dir, 'auth-').length === 2 && seenCount(l.dir) === 2), true)
  await until(() => files(l.dir, 'challenge-').length === 2)
  const seen = JSON.parse(readFileSync(join(l.dir, 'seen.json'), 'utf8'))
  for (const s of seen) assert.match(s.authFd, /^pipe:\[/)
  assert.deepEqual(files(l.dir, 'challenge-'), ['', '']) // nothing before the proof
  assert.equal(readFileSync(join(l.dir, 'auth-' + seen[0].pid), 'utf8'), '1')
  assert.equal(await until(() => existsSync(join(l.dir, 'auth-' + seen[1].pid))), true)
  assert.equal(readFileSync(join(l.dir, 'auth-' + seen[1].pid), 'utf8'), '1')
  process.kill(seen[0].ppid, 'SIGTERM')
  assert.equal(await l.exited, 0)
})

test('a failed proof never authorizes', async () => {
  for (const flags of [['bad-proof'], ['exit-once', 'fail-reproof']]) {
    await portFree()
    const l = launch({ flags })
    await until(() => seenCount(l.dir) >= (flags.length === 1 ? 1 : 2) && (flags.length === 1 || l.out().includes('unavailable')))
    await new Promise(r => setTimeout(r, 200))
    const seen = JSON.parse(readFileSync(join(l.dir, 'seen.json'), 'utf8'))
    const failed = seen.at(-1).pid
    assert.notEqual(existsSync(join(l.dir, 'auth-' + failed)) && readFileSync(join(l.dir, 'auth-' + failed), 'utf8'), '1')
    if (flags.length === 1) assert.equal(await l.exited, 1)
    else { process.kill(seen[0].ppid, 'SIGTERM'); assert.equal(await l.exited, 1) }
  }
})

test('unavailable with a closed stdout still holds the port until SIGTERM', async () => {
  await portFree()
  const l = launch({ flags: ['exit-once', 'fail-reproof'] })
  assert.equal(await l.ready(), true)
  l.child.stdout.destroy()
  assert.equal(await until(() => seenCount(l.dir) === 2), true)
  await new Promise(r => setTimeout(r, 500))
  const seen = JSON.parse(readFileSync(join(l.dir, 'seen.json'), 'utf8'))
  assert.equal(alive(seen[0].ppid), true)
  const bound = await new Promise(r => { const s = connect(28142, '127.0.0.1'); s.on('connect', () => { s.destroy(); r(true) }); s.on('error', () => r(false)) })
  assert.equal(bound, true)
  process.kill(seen[0].ppid, 'SIGTERM')
  assert.equal(await l.exited, 1)
  await portFree()
})
