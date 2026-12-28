import { randomUUID } from 'node:crypto'

// Only a user pressing the panel button reaches here. Use the host's normal
// tool pipeline, including its guards. Do not persist or display screen text.
export async function openXunxia(tools, signal) {
  if (typeof tools?.execute !== 'function') return false
  const id = 'xunxia_' + randomUUID().replaceAll('-', '')
  try {
    const batch = await tools.execute({
      calls: [{ type: 'tool-call', id, name: 'mcp__phone__open',
        arguments: JSON.stringify({ app: 'dev.shmx.smsbridge' }) }],
      signal: AbortSignal.any([signal, AbortSignal.timeout(12000)]),
    })
    const result = batch.results.find(r => r.callId === id)?.result
    return !!result && !result.isError
  } catch { return false }
}
