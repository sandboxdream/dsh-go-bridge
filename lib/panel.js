import { dashboard } from './dashboard.js'
import { openXunxia } from './open.js'

const later = (label, result) => ({pending:{label, timeoutMs:18000}, result})

// Network requests are local, bounded and independent of chat or a model.
export function installPanel(ui, client, getTools = () => null) {
  const stop = new AbortController()
  const feeds = new Set()
  let pendingUntil = 0
  let message = ''
  let timer
  let cached
  let refreshAt = 0
  let checking
  let generation = 0

  function update() {
    generation++
    refreshAt = 0
    checking = undefined
    if (stop.signal.aborted) return
    const code = pendingUntil > Date.now() && client.getKey(false)?.code
    const data = code ? { text: '讯匣 ' + code, icon:'phone' } : null
    for (const emit of feeds) emit(data)
    ui.refresh?.('dashboard')
  }

  function finishWaiting(text = '') {
    pendingUntil = 0
    clearTimeout(timer)
    message = text
    update()
  }

  function waitForApproval() {
    const until = Date.now() + 120000
    pendingUntil = until
    clearTimeout(timer)
    const check = async () => {
      if (stop.signal.aborted || pendingUntil !== until) return
      if (Date.now() >= until) return finishWaiting('确认已超时，可在此重新发起。')
      try {
        await client.rpc('ping', {}, AbortSignal.any([stop.signal, AbortSignal.timeout(3000)]))
        if (pendingUntil === until) finishWaiting()
      } catch (error) {
        if (pendingUntil !== until || stop.signal.aborted) return
        if (/XUNXIA_(AUTH|IDENTITY)/.test(error.message)) return finishWaiting()
        timer = setTimeout(check, 5000).unref()
      }
    }
    timer = setTimeout(check, 2500).unref()
    update()
  }

  async function inspect() {
    const signal = AbortSignal.any([stop.signal, AbortSignal.timeout(1900)])
    let key
    try {
      key = client.getKey(false)
      if (!key?.server) return {kind: await client.available(signal) ? 'new' : 'offline'}
      const info = await client.rpc('xunxia/status', {}, signal)
      if (!Array.isArray(info.enabled)) return {kind:'failed'}
      if (pendingUntil) finishWaiting()
      return {kind:'ready', info}
    } catch (error) {
      if (signal.aborted || /XUNXIA_(OFFLINE|UNPAIRED)/.test(error.message))
        return {kind:'offline', saved:!!key?.server && !key.pending}
      if (/XUNXIA_IDENTITY/.test(error.message)) return {kind:'unverified'}
      if (/XUNXIA_PENDING/.test(error.message) && key?.code) {
        if (!pendingUntil && !stop.signal.aborted) waitForApproval()
        return {kind:'pending',code:key.code}
      }
      if (/XUNXIA_AUTH/.test(error.message)) {
        if (pendingUntil) finishWaiting()
        return {kind:'denied'}
      }
      return {kind:'failed'}
    }
  }

  async function view() {
    if (!cached || Date.now() >= refreshAt) {
      const before = generation
      checking ??= inspect()
      const result = await checking
      if (generation === before) {
        checking = undefined
        cached = result
        refreshAt = Date.now() + 1200
      }
      return dashboard(result,message)
    }
    return dashboard(cached,message)
  }

  ui.strip?.('connection', (_scope, emit) => {
    feeds.add(emit)
    const code = pendingUntil > Date.now() && client.getKey(false)?.code
    emit(code ? {text:'讯匣 ' + code, icon:'phone'} : null)
    return () => feeds.delete(emit)
  })
  ui.panel('dashboard', {
    // Core publishes refresh events only for live panels. No message content,
    // access codes or screen text is sent through this feed.
    data(_scope, emit) { emit({}) },
    view,
    actions: {
      pair: () => later('正在请求配对', async signal => {
        const state = await client.pair(AbortSignal.any([signal, stop.signal]))
        if (stop.signal.aborted) return
        if (state === 'pending') {
          message = ''
          waitForApproval()
        } else {
          finishWaiting({
            paired: '',
            storage: '无法保存配对信息，请检查引擎的私有存储。',
            busy: '已有其他配对请求，请先在讯匣拒绝不认识的请求。',
            occupied: '讯匣已绑定其他插件。请核对设备后在连接管理中手动解除。',
            failed: '配对请求未送达。请在讯匣确认服务正在运行后重试。',
          }[state])
        }
        return {toast:state === 'pending' ? '请在讯匣核对配对码' : (message || '已配对')}
      }),
      check() {
        message = ''
        update()
        return {refresh:'dashboard'}
      },
      open: () => later('正在打开讯匣', async signal => {
        const ok = await openXunxia(getTools(), signal)
        message = ok ? '已请求打开讯匣。如未跳转，请点配对通知或手动切回。' :
          '手机操作不可用或未获批准。请点配对通知或手动打开讯匣，无需让模型排查。'
        update()
        return {toast:ok ? '已请求打开讯匣' : '请点通知或手动打开讯匣'}
      }),
    },
  })

  return {
    async onInstall() {
      const state = await client.acceptInvitation(stop.signal)
      if (!state || stop.signal.aborted) return
      if (state === 'pending') return waitForApproval()
      message = state === 'paired' ? '' : '请在讯匣检查已有配对或待确认请求。'
      update()
    },
    dispose() {
      stop.abort()
      clearTimeout(timer)
      feeds.clear()
    },
  }
}
