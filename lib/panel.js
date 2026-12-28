import { help } from './client.js'

// Pairing is intentionally a user-interface action, never a model tool.
export function installPanel(ui, client) {
  let message = '启动本机 DSH Bridge 后，点下方按钮。配对仅需一次。'
  ui.panel('bridge', {
    view() {
      let code
      try { code = client.getKey(false)?.code } catch {}
      const children = [{ type: 'text', text: message }]
      if (code) children.push({ type: 'metric', label: '本机校验码', value: code })
      children.push({ type: 'actions', items: [
        { label: '发起配对', action: 'pair' }, { label: '检查连接', action: 'check' },
      ] })
      return { type: 'stack', children }
    },
    actions: {
      async pair() {
        message = await client.pair()
        return { refresh: 'bridge' }
      },
      async check() {
        try {
          const { tools } = await client.rpc('tools/list', {})
          message = '已连接 · 手机已开放 ' + tools.length + ' 个工具。'
        } catch { message = help }
        return { refresh: 'bridge' }
      },
    },
  })
}
