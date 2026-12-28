import { help } from './client.js'

// A native install can request approval. Neither loading nor any tool can grant it.
export function installPanel(ui, client) {
  let message = '安装后会自动请求配对。未收到请求时可手动发起。'
  let until = 0
  const feeds = new Set()
  const stop = new AbortController()
  let timer

  function showCode() {
    if (Date.now() >= until) return null
    try { return client.getKey(false)?.code } catch { return null }
  }

  function refresh() {
    if (stop.signal.aborted) return
    const code = showCode()
    for (const emit of feeds) emit(code ? { text: '配对码 ' + code, icon: 'phone' } : null)
    ui.refresh?.('bridge')
  }

  function waitForApproval() {
    message = '请在两分钟内回到 DSH Bridge，核对校验码并确认。'
    until = Date.now() + 120000
    clearTimeout(timer)
    const check = async () => {
      if (stop.signal.aborted || !until) return
      if (Date.now() >= until) {
        until = 0
        message = '请检查连接。配对请求过期后可以手动发起。'
      } else {
        try {
          await client.rpc('ping', {}, stop.signal)
          until = 0
          message = '已连接，可以直接在对话中查询。'
        } catch {
          if (!stop.signal.aborted && until) timer = setTimeout(check, 4000).unref()
          return
        }
      }
      refresh()
    }
    timer = setTimeout(check, 3000).unref()
    refresh()
  }

  ui.strip?.('pairing', (_scope, emit) => {
    feeds.add(emit)
    const code = showCode()
    emit(code ? { text: '配对码 ' + code, icon: 'phone' } : null)
    return () => feeds.delete(emit)
  })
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
        if (message.startsWith('请在两分钟')) waitForApproval()
        return { refresh: 'bridge' }
      },
      async check() {
        try {
          const { tools } = await client.rpc('tools/list', {})
          message = '已连接 · 手机已开放 ' + tools.length + ' 个工具。'
          until = 0
          refresh()
        } catch { message = showCode() ? '请回到 Bridge 核对校验码并确认。' : help }
        return { refresh: 'bridge' }
      },
    },
  })

  return {
    async onInstall() {
      const state = await client.acceptInvitation(stop.signal)
      if (!state || stop.signal.aborted) return
      if (state === 'pending') return waitForApproval()
      message = state === 'paired' ? '已连接，原配对有效。' : '请检查 Bridge 中已有的配对或请求。'
      refresh()
    },
    dispose() {
      stop.abort()
      clearTimeout(timer)
      feeds.clear()
    },
  }
}
