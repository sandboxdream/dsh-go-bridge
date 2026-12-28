import test from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { createPublicKey, verify, sign, generateKeyPairSync } from 'node:crypto'
import { identity } from '../lib/identity.js'
import { BridgeClient } from '../lib/client.js'
import { installPanel } from '../lib/panel.js'

function localServer() {
  const keys = generateKeyPairSync('ec', {namedCurve:'prime256v1'})
  const server = keys.publicKey.export({type:'spki',format:'der'}).toString('base64')
  return {
    server,
    challenge(path) {
      const fresh = new URL(path,'http://localhost').searchParams.get('client')
      const nonce = 'A'.repeat(32)
      const proof = sign('sha256', Buffer.from(['DSH-Bridge/server/1',fresh,nonce].join('\n')),keys.privateKey)
      return {status:200,text:JSON.stringify({nonce,server,proof:proof.toString('base64')})}
    }
  }
}

function setup(t, send) {
  const dir = mkdtempSync(join(tmpdir(), 'dsh-bridge-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return new BridgeClient(create => identity(dir, create), send)
}

test('model calls cannot initiate pairing or create a key', async t => {
  let sent = 0
  const client = setup(t, () => sent++)
  await assert.rejects(client.call('device_status', {}))
  assert.equal(sent, 0)
  assert.equal(client.getKey(false), null)
})

test('only a native panel action requests approval and the key survives reload', async t => {
  const local = localServer()
  let reg
  const client = setup(t, async (path, body) => {
    if (path.startsWith('/plugin/challenge?')) return local.challenge(path)
    assert.equal(path, '/plugin/pair')
    assert.equal(body, client.getKey(false).publicKey + ':' + local.server)
    return {status: 200, text: 'pending'}
  })
  installPanel({panel: (_, value) => { reg = value }}, client)
  assert.equal(reg.view().children.length, 2)
  assert.deepEqual(await reg.actions.pair(), {refresh:'bridge'})
  const code = client.getKey(false).code
  assert.match(code, /^[0-9A-F]{4} [0-9A-F]{4} [0-9A-F]{4}$/)
  assert.equal(reg.view().children[1].value, code)
  assert.equal(client.getKey(true).code, code)
})

test('auth proof covers nonce, path and exact UTF-8 body', async t => {
  const local = localServer()
  const client = setup(t, async (path, body, header) => {
    if (path.startsWith('/plugin/challenge?')) return local.challenge(path)
    assert.equal(path, '/mcp')
    const key = createPublicKey({ key: Buffer.from(client.getKey(false).publicKey, 'base64'), format:'der', type:'spki' })
    const payload = Buffer.from(['DSH-Bridge/1','POST',path,'A'.repeat(32),body].join('\n'))
    assert.ok(verify('sha256', payload, key, Buffer.from(header.split('.')[1], 'base64url')))
    assert.equal(JSON.parse(body).params.arguments.keywords,'收件')
    return {status:200, text:JSON.stringify({jsonrpc:'2.0', id:1, result:{content:[{type:'text', text:'{}'}]}})}
  })
  client.getKey(true).pin(local.server)
  assert.equal(await client.call('sms_search', {keywords:'收件'}), '{}')
})

test('abort and rejected challenge do not send query payloads', async t => {
  const calls = []
  const client = setup(t, async path => { calls.push(path); return {status:401, text:'invalid'} })
  client.getKey(true).pin(localServer().server)
  await assert.rejects(client.call('sms_recent', {}))
  assert.equal(calls.length, 3)
  assert.ok(calls[0].startsWith('/plugin/challenge?'))
  await assert.rejects(client.call('sms_recent', {}, AbortSignal.abort()), {name:'AbortError'})
})

test('an unrecognized listener gets no tool request or search text', async t => {
  const original = localServer()
  const different = localServer()
  const calls = []
  const client = setup(t, async (path, body) => {
    calls.push({path, body})
    return different.challenge(path)
  })
  client.getKey(true).pin(original.server)
  await assert.rejects(client.call('sms_search', {keywords:'private search'}))
  assert.equal(calls.length, 3)
  assert.ok(calls.every(c => c.body === undefined))
  assert.ok(!calls[0].path.includes('private'))
})

test('a proof from a different request is not accepted', async t => {
  const local = localServer()
  const calls = []
  const client = setup(t, async path => {
    calls.push(path)
    return local.challenge('/plugin/challenge?client=another')
  })
  client.getKey(true).pin(local.server)
  await assert.rejects(client.call('sms_recent', {}))
  assert.equal(calls.length, 3)
})

test('a busy default port falls back without transmitting private data or repeating calls', async t => {
  const local = localServer()
  const other = localServer()
  const attempts = []
  let active = 18767
  const client = setup(t, async (path, body, auth, signal, agent, port) => {
    attempts.push([port, body !== undefined])
    if (body === undefined) return (port === active ? local : other).challenge(path)
    assert.equal(port, active)
    return {status:200, text:JSON.stringify({jsonrpc:'2.0', id:1, result:{content:[{type:'text',text:'OK'}]}})}
  })
  client.getKey(true).pin(local.server)
  assert.equal(await client.call('sms_recent', {}), 'OK')
  assert.deepEqual(attempts, [[18765,false],[18766,false],[18767,false],[18767,true]])
  attempts.length = 0
  active = 18765
  assert.equal(await client.call('sms_recent', {}), 'OK')
  assert.deepEqual(attempts, [[18767,false],[18765,false],[18765,true]])
})

test('first pairing skips unrelated local services', async t => {
  const local = localServer()
  const posts = []
  const client = setup(t, async (path, body, auth, signal, agent, port) => {
    if (body === undefined) return port === 18765 ? {status:200,text:'unrelated'} : local.challenge(path)
    posts.push(port)
    return {status:200,text:'pending'}
  })
  await client.pair()
  assert.deepEqual(posts,[18766])
  assert.equal(client.getKey(false).server,local.server)
})
