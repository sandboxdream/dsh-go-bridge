import { Agent, request } from 'node:http'
import { createPublicKey, randomBytes, verify } from 'node:crypto'
import { identity } from './identity.js'
import { offline } from './recovery.js'

// Fixed loopback destination. No environment proxy, redirects or model-supplied endpoints.
const ports = Object.freeze([18765, 18766, 18767])
function loopback(path, body, authorization, signal, agent, port) {
  if (!ports.includes(port)) throw new Error('不支持的本机端口')
  return new Promise((resolve, reject) => {
    const headers = body === undefined ? {} : {
      authorization,
      'content-type': path === '/mcp' ? 'application/json' : 'text/plain',
      'content-length': Buffer.byteLength(body),
      accept: 'application/json, text/event-stream, text/plain',
    }
    const req = request({
      hostname: '127.0.0.1', port, path, agent, signal, headers,
      method: body === undefined ? 'GET' : 'POST',
    }, res => {
      const chunks = []
      let size = 0
      res.on('error', reject)
      res.on('data', chunk => {
        size += chunk.length
        if (size > 2 * 1024 * 1024) res.destroy(new Error('响应过大'))
        else chunks.push(chunk)
      })
      res.on('end', () => resolve({ status: res.statusCode, text: Buffer.concat(chunks).toString('utf8') }))
    })
    req.on('error', reject)
    req.end(body)
  })
}

export const help = '请打开「全部功能 → 讯匣」查看连接并配对。不要用对话继续排障。'
class BridgeFailure extends Error {}

export class BridgeClient {
  constructor(getKey = create => identity(undefined, create), send = loopback) {
    this.getKey = getKey
    this.send = send
    this.lastPort = ports[0]
    this.lastWake = 0
  }

  async signed(key, path, body, cancel) {
    const timeout = AbortSignal.timeout(path === '/mcp' ? 18000 : 5500)
    const signal = cancel ? AbortSignal.any([timeout, cancel]) : timeout
    const installing = path === '/plugin/install'
    const pairing = installing || path === '/plugin/pair'
    if (!pairing && !key?.server) throw new BridgeFailure('XUNXIA_UNPAIRED：' + help)
    let unverified = false
    for (const port of [this.lastPort, ...ports.filter(p => p !== this.lastPort)]) {
      signal.throwIfAborted()
      // Only probe using a fresh random challenge. Never retry a query or
      // pairing POST on a different listener after transmission begins.
      const session = await this.connect(port, key, pairing, signal, installing).catch(e => {
        if (e instanceof BridgeFailure) unverified = true
        return null
      })
      if (!session) continue
      const { server, agent, nonce } = session
      try {
        if (installing && !key) key = this.getKey(true)
        if (pairing) body = key.publicKey + ':' + server
        const result = await this.send(path, body, key.authorize(path, nonce, body), signal, agent, port)
        if (pairing && result.status === 200 && ['pending', 'paired'].includes(result.text))
          key.pin(server, result.text === 'pending')
        this.lastPort = port
        return result
      } finally {
        agent.destroy()
      }
    }
    signal.throwIfAborted()
    if (unverified) throw new BridgeFailure('XUNXIA_IDENTITY：未能验证手机服务身份，请由用户检查。')
    if (key?.pending) throw new BridgeFailure('XUNXIA_UNPAIRED：配对尚未确认，请用户检查。')
    if (!pairing && body.includes('"method":"tools/call"')) {
      if (Date.now() - this.lastWake < 120000)
        throw new BridgeFailure('XUNXIA_STOP：服务仍离线，立即停止所有重试，请用户手动打开讯匣。')
      this.lastWake = Date.now()
    }
    throw new BridgeFailure(offline)
  }

  async connect(port, key, pairing, signal, installing) {
    const probe = AbortSignal.any([signal, AbortSignal.timeout(1400)])
    // A proof is valid only on this connection. Never reconnect for the data POST.
    const agent = new Agent({ keepAlive: true, maxSockets: 1 })
    let opened = false
    agent.createConnection = function (opts, done) {
      if (opened) { done(new Error(help)); return }
      opened = true
      return Agent.prototype.createConnection.call(this, opts, done)
    }
    try {
      const fresh = randomBytes(24).toString('base64url')
      const challenge = await this.send('/plugin/challenge?client=' + fresh + (installing ? '&install=1' : ''),
        undefined, undefined, probe, agent, port)
      if ([401, 403, 429].includes(challenge.status)) throw new BridgeFailure(help)
      if (challenge.status !== 200 || challenge.text.length > 1024) throw new Error(help)
      const { nonce, server, proof } = JSON.parse(challenge.text)
      if (typeof nonce !== 'string' || !/^[A-Za-z0-9_-]{32}$/.test(nonce) ||
          typeof server !== 'string' || (!pairing && server !== key.server) ||
          (installing && key?.server && server !== key.server)) throw new BridgeFailure(help)
      const der = Buffer.from(server, 'base64')
      if (der.length !== 91 || der.toString('base64') !== server) throw new BridgeFailure(help)
      const peer = createPublicKey({key: der, format: 'der', type: 'spki'})
      if (peer.asymmetricKeyType !== 'ec' || peer.asymmetricKeyDetails.namedCurve !== 'prime256v1' ||
          !verify('sha256', Buffer.from([installing ? 'DSH-Bridge/install/1' : 'DSH-Bridge/server/1', fresh, nonce].join('\n')), peer, Buffer.from(proof, 'base64'))) {
        throw new BridgeFailure(help)
      }
      return { server, agent, nonce }
    } catch (e) {
      agent.destroy()
      throw e
    }
  }

  async available(signal) {
    for (const port of [this.lastPort, ...ports.filter(p => p !== this.lastPort)]) {
      signal.throwIfAborted()
      const session = await this.connect(port, null, true, signal, false).catch(() => null)
      if (session) {
        session.agent.destroy()
        this.lastPort = port
        return true
      }
    }
    return false
  }

  async acceptInvitation(signal) {
    try {
      const key = this.getKey(false)
      const reply = await this.signed(key, '/plugin/install', '', signal)
      if (reply.status === 200 && ['pending', 'paired', 'occupied', 'busy'].includes(reply.text)) return reply.text
    } catch {
      // No active install window is the normal case after a service restart.
    }
    return null
  }

  async pair(signal) {
    let key
    try { key = this.getKey(true) } catch { return 'storage' }
    try {
      const reply = await this.signed(key, '/plugin/pair', '', signal)
      if (reply.status === 200 && ['paired','pending','busy','occupied'].includes(reply.text)) return reply.text
    } catch { signal?.throwIfAborted() }
    return 'failed'
  }

  async rpc(method, params, cancel) {
    try {
      const key = this.getKey(false)
      if (!key) throw new BridgeFailure('XUNXIA_UNPAIRED：' + help)
      // A pending installation may probe authorization with ping only. Never
      // disclose the search terms or ask the model to wake an unapproved peer.
      if (key.pending && method !== 'ping') await this.rpc('ping', {}, cancel)
      const body = JSON.stringify({ jsonrpc: '2.0', id: 1, method, params })
      const reply = await this.signed(key, '/mcp', body, cancel)
      if (reply.status === 401 || reply.status === 403) {
        if (!key.pending) key.pin(key.server, true)
        if (reply.status === 403) throw new BridgeFailure('XUNXIA_PENDING：等待用户在讯匣确认，停止调用。')
        throw new BridgeFailure('XUNXIA_AUTH：授权已解除或未确认。' + help)
      }
      if (reply.status !== 200) throw new Error()
      const rpc = JSON.parse(reply.text)
      if (rpc.jsonrpc !== '2.0' || rpc.id !== 1 || !rpc.result) throw new Error()
      if (key.pending && method === 'ping') {
        if (rpc.result.isError || typeof rpc.result !== 'object' || Array.isArray(rpc.result)) throw new Error()
        key.pin(key.server)
      }
      if (method === 'tools/call') this.lastWake = 0
      return rpc.result
    } catch (e) {
      cancel?.throwIfAborted()
      if (e instanceof BridgeFailure) throw e
      throw new BridgeFailure('XUNXIA_UNAVAILABLE：连接中断或返回异常，请稍后重试。')
    }
  }

  async call(name, args, signal) {
    const result = await this.rpc('tools/call', { name, arguments: args }, signal)
    const text = result.content?.[0]?.text
    if (typeof text !== 'string') throw new Error('请更新讯匣。')
    if (result.isError) {
      let code
      try { code = JSON.parse(text).code } catch {}
      const reason = {
        MODULE_OFF: '请先在讯匣中开启对应模块。',
        SMS_PERMISSION: '请先在讯匣授予短信读取权限。',
        NOTIFICATION_PERMISSION: '请授予讯匣通知使用权。',
        HISTORY_OFF: '请先在讯匣通知中心开启历史记录。',
        USAGE_PERMISSION: '请在手机上授予讯匣使用情况访问权。',
        SENT_DISABLED: '手机已关闭已发送短信访问。',
      }[code]
      throw new Error(typeof reason === 'string' ? reason : '查询未完成，请检查工具参数和手机授权。')
    }
    return text
  }
}
