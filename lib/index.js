import { readFileSync } from 'node:fs'
import { defineTool } from '@deepseek-ai/dsh-tools'
import { BridgeClient } from './client.js'
import { installPanel } from './panel.js'
import { installRecovery } from './recovery.js'

export const name = 'shmx-xunxia'
const catalog = JSON.parse(readFileSync(new URL('./tools.json', import.meta.url), 'utf8'))

export function apply(ctx) {
  const client = new BridgeClient()
  let services
  installRecovery(ctx)
  ctx.inject(['dshGo'], native => {
    const panel = installPanel(native.dshGo, client, () => services)
    native.on('dispose', panel.dispose)
    void panel.onInstall().catch(() => {})
  })
  ctx.inject(['tools'], host => {
    services = host.tools
    host.on('dispose', () => { services = undefined })
    for (const tool of catalog) {
      const { properties, required } = tool.inputSchema
      // DSH's DSL supports scalar types and enums, but not JSON Schema bounds.
      const parameters = Object.fromEntries(Object.entries(properties).map(([field, spec]) => {
        const arg = { type: spec.type, description: spec.description }
        if (spec.enum) arg.enum = spec.enum
        if (spec.maximum < 1000) arg.description += '（' + spec.minimum + '–' + spec.maximum + '）'
        if (required.includes(field)) arg.required = true
        return [field, arg]
      }))
      host.tools.register(defineTool({
        name: tool.name === 'bridge_status' ? 'xunxia_status' : 'xunxia_' + tool.name,
        description: '讯匣 · ' + tool.description,
        deferLoading: true,
        parameters,
        output: {
          schema: { type: 'string' },
          render: (_args, value) => [{ type: 'text', text: value }],
        },
        timeoutMs: 20000,
        isConcurrencySafe: () => true,
        execute: (args, exec) => client.call(tool.name, args, exec.signal),
      }))
    }
  })
}
