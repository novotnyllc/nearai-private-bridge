// Validate a local Chat Completions request and replay a verified reply.
// Only known fields pass. Remote content, hosted tools, opaque state and salts are refused.
const hosted = new Set(['web_search', 'web_search_preview', 'image_generation', 'file_search',
  'computer_use', 'computer_use_preview', 'code_interpreter', 'mcp', 'tool_search', 'local_shell', 'x_search',
  'advisor', 'consult_advisor', 'image_gen', 'video_gen', 'video_generation'])
const requestKeys = new Set(['model', 'messages', 'stream', 'stream_options', 'max_tokens', 'max_completion_tokens',
  'temperature', 'top_p', 'tools', 'tool_choice', 'parallel_tool_calls'])
const maxTokens = 65_536

function need(condition) {
  if (!condition) throw new Error('unsupported chat data')
}

const plain = value => value !== null && typeof value === 'object' && !Array.isArray(value)
const only = (value, keys) => plain(value) && Object.keys(value).every(key => keys.includes(key))
const isText = content => typeof content === 'string' ||
  (Array.isArray(content) && content.length > 0 && content.every(p => only(p, ['type', 'text']) && p.type === 'text' && typeof p.text === 'string'))
const callId = id => typeof id === 'string' && /^[A-Za-z0-9_.:-]{1,128}$/.test(id)

export function allowedFunction(name) {
  if (typeof name !== 'string' || !/^[A-Za-z0-9_-]{1,64}$/.test(name)) return false
  const lower = name.toLowerCase().replaceAll('-', '_')
  return !lower.includes('mcp__') && !lower.includes('opencodex_tool_search') &&
    !hosted.has(lower.split('__').at(-1)) &&
    !/(^|_)(advisor|web_search|image_gen|video_gen)(_|$)/.test(lower)
}

// Shared by requests and signed answers: a non-empty ID, an allowed function and JSON object arguments.
function validCall(c) {
  if (!plain(c) || c.type !== 'function' || !callId(c.id) || !plain(c.function) || !allowedFunction(c.function.name) ||
      typeof c.function.arguments !== 'string') return false
  try {
    return plain(JSON.parse(c.function.arguments))
  } catch {
    return false
  }
}

// A signed answer must be internally consistent before anything is released.
export function checkSignedChoice(choice) {
  const message = choice?.message
  need(plain(message) && message.role === 'assistant' && (message.content == null || typeof message.content === 'string') &&
    (message.reasoning_content == null || typeof message.reasoning_content === 'string'))
  const calls = message.tool_calls ?? []
  need(Array.isArray(calls) && calls.every(validCall) && new Set(calls.map(call => call.id)).size === calls.length)
  need(choice.finish_reason === 'tool_calls' ? calls.length > 0 : calls.length === 0)
  need(calls.length > 0 || Boolean(message.content) || Boolean(message.reasoning_content))
}

function message(m, pending) {
  need(plain(m))
  if (m.role === 'tool') {
    need(only(m, ['role', 'tool_call_id', 'content']) && pending.delete(m.tool_call_id) && isText(m.content))
    return { role: 'tool', tool_call_id: m.tool_call_id, content: m.content }
  }
  // Every earlier call needs its output before the conversation continues.
  need(pending.size === 0)
  if (m.role === 'assistant') {
    need(only(m, ['role', 'content', 'tool_calls', 'reasoning_content']) && (m.content == null || isText(m.content)))
    const out = { role: 'assistant', content: m.content ?? null }
    if (m.reasoning_content !== undefined) {
      need(typeof m.reasoning_content === 'string')
      out.reasoning_content = m.reasoning_content
    }
    if (m.tool_calls !== undefined) {
      need(Array.isArray(m.tool_calls) && m.tool_calls.length > 0)
      out.tool_calls = m.tool_calls.map(c => {
        need(only(c, ['id', 'type', 'function']) && only(c.function, ['name', 'arguments']) && validCall(c) && !pending.has(c.id))
        pending.add(c.id)
        return { id: c.id, type: 'function', function: { name: c.function.name, arguments: c.function.arguments } }
      })
    }
    need(out.content !== null || out.tool_calls || Boolean(out.reasoning_content))
    return out
  }
  need(['system', 'user'].includes(m.role) && only(m, ['role', 'content']) && isText(m.content))
  return { role: m.role, content: m.content }
}

function tool(t) {
  need(only(t, ['type', 'function']) && t.type === 'function' &&
    only(t.function, ['name', 'description', 'parameters', 'strict']) && allowedFunction(t.function.name))
  const { name, description, parameters, strict } = t.function
  need(description === undefined || typeof description === 'string')
  need(parameters === undefined || (plain(parameters) && parameters.type === 'object'))
  need(strict === undefined || typeof strict === 'boolean')
  return { type: 'function', function: { name, description, parameters, strict } }
}

export function toVerifiedChat(body, models) {
  need(plain(body) && Object.keys(body).every(key => requestKeys.has(key)) && models.includes(body.model))
  need(body.stream === undefined || typeof body.stream === 'boolean')
  need(body.stream_options === undefined || (body.stream === true && only(body.stream_options, ['include_usage']) &&
    typeof body.stream_options.include_usage === 'boolean'))
  need(Array.isArray(body.messages) && body.messages.length > 0)
  const pending = new Set()
  const messages = body.messages.map(m => message(m, pending))
  need(pending.size === 0 && messages.at(-1).role !== 'assistant')
  const out = { model: body.model, messages, stream: false }
  need(body.max_tokens === undefined || body.max_completion_tokens === undefined)
  const max = body.max_completion_tokens ?? body.max_tokens
  if (max !== undefined) {
    need(Number.isInteger(max) && max > 0 && max <= maxTokens)
    out.max_tokens = max
  }
  if (body.temperature !== undefined) {
    need(typeof body.temperature === 'number' && body.temperature >= 0 && body.temperature <= 2)
    out.temperature = body.temperature
  }
  if (body.top_p !== undefined) {
    need(typeof body.top_p === 'number' && body.top_p > 0 && body.top_p <= 1)
    out.top_p = body.top_p
  }
  if (body.parallel_tool_calls !== undefined) {
    need(typeof body.parallel_tool_calls === 'boolean')
    out.parallel_tool_calls = body.parallel_tool_calls
  }
  if (body.tools !== undefined) {
    need(Array.isArray(body.tools) && body.tools.length > 0)
    out.tools = body.tools.map(tool)
    need(new Set(out.tools.map(t => t.function.name)).size === out.tools.length)
  }
  const choice = body.tool_choice
  if (choice !== undefined) {
    if (['auto', 'none', 'required'].includes(choice)) need(choice === 'none' || out.tools || choice === 'auto')
    else need(only(choice, ['type', 'function']) && choice.type === 'function' && only(choice.function, ['name']) &&
      out.tools?.some(t => t.function.name === choice.function.name))
    out.tool_choice = choice
  }
  return out
}

function usageOf(usage) {
  if (!plain(usage)) return undefined
  const out = {}
  for (const key of ['prompt_tokens', 'completion_tokens', 'total_tokens'])
    if (Number.isInteger(usage[key]) && usage[key] >= 0) out[key] = usage[key]
  return out
}

// Build the reply locally from a verified completion, as JSON or as Chat SSE ending in [DONE].
export function replay(result, stream, includeUsage = false) {
  const choice = result.choices[0]
  const source = choice.message
  const message = { role: 'assistant', content: typeof source.content === 'string' ? source.content : null }
  if (typeof source.reasoning_content === 'string') message.reasoning_content = source.reasoning_content
  if (source.tool_calls?.length) message.tool_calls = source.tool_calls.map(c =>
    ({ id: c.id, type: 'function', function: { name: c.function.name, arguments: c.function.arguments } }))
  const base = { id: result.id, created: result.created, model: result.model }
  const usage = usageOf(result.usage)
  if (!stream) return JSON.stringify({ ...base, object: 'chat.completion',
    choices: [{ index: 0, message, finish_reason: choice.finish_reason }], usage })
  const chunk = (choices, extra) => 'data: ' + JSON.stringify({ ...base, object: 'chat.completion.chunk', choices, ...extra }) + '\n\n'
  const delta = { ...message }
  if (delta.tool_calls) delta.tool_calls = delta.tool_calls.map((c, index) => ({ index, ...c }))
  let out = chunk([{ index: 0, delta, finish_reason: null }]) +
    chunk([{ index: 0, delta: {}, finish_reason: choice.finish_reason }])
  if (includeUsage) out += chunk([], { usage })
  return out + 'data: [DONE]\n\n'
}
