// Validate a local Chat Completions request and replay a verified reply.
// Only known fields pass. Remote content, hosted tools, opaque state and salts are refused.
const hosted = new Set(['web_search', 'web_search_preview', 'image_generation', 'file_search',
  'computer_use', 'computer_use_preview', 'code_interpreter', 'mcp', 'tool_search', 'local_shell', 'x_search',
  'advisor', 'consult_advisor', 'image_gen', 'video_gen', 'video_generation'])
const requestKeys = new Set(['model', 'messages', 'stream', 'stream_options', 'max_tokens', 'max_completion_tokens',
  'prompt_cache_key', 'stop', 'frequency_penalty', 'presence_penalty', 'response_format', 'seed', 'n', 'store',
  'temperature', 'top_p', 'reasoning_effort', 'tools', 'tool_choice', 'parallel_tool_calls'])

function need(condition) {
  if (!condition) throw new Error('unsupported chat data')
}

const plain = value => value !== null && typeof value === 'object' && !Array.isArray(value)
const only = (value, keys) => plain(value) && Object.keys(value).every(key => keys.includes(key))
const isText = content => typeof content === 'string' ||
  (Array.isArray(content) && content.length > 0 && content.every(p => only(p, ['type', 'text']) && p.type === 'text' && typeof p.text === 'string'))
const callId = id => typeof id === 'string' && /^[A-Za-z0-9_.:-]{1,128}$/.test(id)

const validName = name => typeof name === 'string' && /^[A-Za-z0-9_-]{1,64}$/.test(name)

export function allowedFunction(name) {
  if (!validName(name)) return false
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
  need(choice.finish_reason === 'length' || calls.length > 0 || Boolean(message.content) || Boolean(message.reasoning_content))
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
    need(only(m, ['role', 'content', 'tool_calls', 'reasoning_content', 'reasoning']) && (m.content == null || isText(m.content)))
    const out = { role: 'assistant', content: m.content ?? null }
    if (m.reasoning_content !== undefined || m.reasoning !== undefined) {
      const reasoning = m.reasoning_content === undefined ? m.reasoning : m.reasoning_content
      need(typeof reasoning === 'string' && (m.reasoning === undefined || m.reasoning === reasoning))
      out.reasoning_content = reasoning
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
  need(['system', 'developer', 'user'].includes(m.role) && only(m, ['role', 'content']) && isText(m.content))
  return { role: m.role === 'developer' ? 'system' : m.role, content: m.content }
}

function tool(t) {
  need(only(t, ['type', 'function']) && t.type === 'function' &&
    only(t.function, ['name', 'description', 'parameters', 'strict']) && validName(t.function.name))
  const { name, description, parameters, strict } = t.function
  need(description === undefined || typeof description === 'string')
  need(parameters === undefined || (plain(parameters) && parameters.type === 'object'))
  need(strict === undefined || typeof strict === 'boolean')
  return { type: 'function', function: { name, description, parameters, strict } }
}

export function toVerifiedChat(body, models, contextLength) {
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
  const max = body.max_completion_tokens === undefined ? body.max_tokens : body.max_completion_tokens
  if (max !== undefined) {
    need(Number.isSafeInteger(max) && max > 0 && (contextLength === undefined || max <= contextLength))
    out.max_tokens = max
  }
  need(body.n === undefined || body.n === 1)
  need(body.store === undefined || body.store === false)
  if (body.prompt_cache_key !== undefined)
    need(typeof body.prompt_cache_key === 'string' && body.prompt_cache_key.trim().length > 0)
  if (body.seed !== undefined) {
    need(Number.isSafeInteger(body.seed))
    out.seed = body.seed
  }
  for (const key of ['frequency_penalty', 'presence_penalty']) {
    if (body[key] === undefined) continue
    need(Number.isFinite(body[key]) && Math.abs(body[key]) <= 2)
    out[key] = body[key]
  }
  if (body.stop !== undefined) {
    const stops = Array.isArray(body.stop) ? body.stop : [body.stop]
    need(stops.length && stops.every(value => typeof value === 'string' && value.length))
    out.stop = body.stop
  }
  const format = body.response_format
  if (format !== undefined) {
    if (format?.type === 'json_schema') {
      const schema = format.json_schema
      need(only(format, ['type', 'json_schema']) && only(schema, ['name', 'description', 'schema', 'strict']) &&
        validName(schema.name) && plain(schema.schema) &&
        (schema.description === undefined || typeof schema.description === 'string') &&
        (schema.strict === undefined || typeof schema.strict === 'boolean'))
    } else need(only(format, ['type']) && ['text', 'json_object'].includes(format.type))
    out.response_format = format
  }
  if (body.reasoning_effort !== undefined) {
    need(typeof body.reasoning_effort === 'string' && body.reasoning_effort.trim().length > 0)
    out.reasoning_effort = body.reasoning_effort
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
    need(Array.isArray(body.tools))
    const tools = body.tools.map(tool)
    need(new Set(tools.map(t => t.function.name)).size === tools.length)
    // OCX advertises hosted functions alongside local tools even when none were requested.
    out.tools = tools.filter(t => allowedFunction(t.function.name))
    if (!tools.length) delete out.tools
    else need(out.tools.length > 0)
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

// Missing detail stays unknown. A malformed or conflicting count invalidates the entire measurement.
function count(...values) {
  const supplied = values.filter(v => v != null)
  if (!supplied.length) return undefined
  const [first] = supplied
  return Number.isSafeInteger(first) && first >= 0 && supplied.every(v => v === first) ? first : null
}

function usageOf(usage) {
  if (!plain(usage)) return undefined
  const prompt = count(usage.prompt_tokens, usage.input_tokens)
  const completion = count(usage.completion_tokens, usage.output_tokens)
  if (prompt == null || completion == null || !Number.isSafeInteger(prompt + completion)) return undefined
  const total = count(usage.total_tokens)
  if (total !== undefined && total !== prompt + completion) return undefined
  const miss = count(usage.prompt_cache_miss_tokens)
  if (miss === null) return undefined
  const cached = count(usage.prompt_tokens_details?.cached_tokens, usage.input_tokens_details?.cached_tokens,
    usage.prompt_cache_hit_tokens, usage.cached_tokens, miss === undefined ? undefined : prompt - miss)
  const reasoning = count(usage.completion_tokens_details?.reasoning_tokens, usage.output_tokens_details?.reasoning_tokens,
    usage.reasoning_tokens)
  if (cached === null || cached > prompt || reasoning === null || reasoning > completion) return undefined
  const out = { prompt_tokens: prompt, completion_tokens: completion, total_tokens: total }
  if (cached !== undefined) out.prompt_tokens_details = { cached_tokens: cached }
  if (reasoning !== undefined) out.completion_tokens_details = { reasoning_tokens: reasoning }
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
  if (includeUsage && usage) out += chunk([], { usage })
  return out + 'data: [DONE]\n\n'
}
