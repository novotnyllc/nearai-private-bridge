// U3 driver: the real bridge() with a fixture catalog. Not a production entry point.
import { readFileSync, writeFileSync } from 'node:fs'
import { bridge, verifiedClient, canonicalModels } from '/opt/u0/app/bridge.mjs'
const [digestFile, keyFile, port, startsFile] = process.argv.slice(2)
const key = readFileSync(keyFile, 'utf8').trim()
let starts = 0
// Records only how many verification clients were created, never request data.
const newClient = () => { writeFileSync(startsFile, String(++starts)); return verifiedClient(key) }
const server = bridge(newClient, readFileSync(digestFile, 'ascii').trim(),
  { models: ['deepseek-ai/DeepSeek-V4.1-Flash-1214-abliterated'], port: +port, timeoutMs: 20_000, retry: { baseMs: 100, maxMs: 400 } })
server.on('error', () => process.exit(1))
server.listen(+port, '127.0.0.1')
