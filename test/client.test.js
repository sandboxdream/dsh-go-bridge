import test from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { createPublicKey, verify, sign, generateKeyPairSync } from 'node:crypto'
import { identity } from '../lib/identity.js'
import { BridgeClient } from '../lib/client.js'
import { installRecovery } from '../lib/recovery.js'
import { installPanel } from '../lib/panel.js'

function localServer() {
  const keys = generateKeyPairSync('ec', {namedCurve:'prime256v1'})
  const server = keys.publicKey.export({type:'spki',format:'der'}).toString('base64')
  return {
    server,
    challenge(path, domain = 'server') {
      const fresh = new URL(path,'http://localhost').searchParams.get('client')
      const nonce = 'A'.repeat(32)
      const proof = sign('sha256', Buffer.from(['DSH-Bridge/' + domain + '/1',fresh,nonce].join('\n')),keys.privateKey)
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

test('manual pairing requests approval and the key survives reload', async t => {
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


test('without an installation invitation no key is created', async t => {
  let hits=0
  const client=setup(t, async (path,body) => {
    assert.match(path,/&install=1$/)
    assert.equal(body,undefined)
    hits++
    return {status:404,text:''}
  })
  assert.equal(await client.acceptInvitation(),null)
  assert.equal(hits,3)
  assert.equal(client.getKey(false),null)
})

test('a signed install invitation triggers one request and the matching strip', async t => {
  const local=localServer()
  let posted=0
  const client=setup(t, async (path, body) => {
    if (body === undefined) return local.challenge(path, 'install')
    assert.equal(path, '/plugin/install')
    assert.ok(body.endsWith(':' + local.server))
    posted++
    return {status:200,text:'pending'}
  })
  let feed, panel, label
  const session=installPanel({
    panel(_,value){panel=value}, strip(_,fn){feed=fn}
  },client)
  const stop=feed({},value=>{label=value})
  assert.equal(label,null)
  await session.onInstall()
  assert.equal(posted,1)
  assert.ok(label.text.includes(client.getKey(false).code))
  assert.equal(panel.view().children[1].value,client.getKey(false).code)
  stop()
  session.dispose()
})

test('normal proof cannot invite and automatic invitations cannot replace the pin', async t => {
  const local=localServer()
  const old=localServer()
  let domain='server'
  let posts=0
  const client=setup(t, async (path, body) => {
    if (body) posts++
    return local.challenge(path, domain)
  })
  await client.acceptInvitation()
  assert.equal(client.getKey(false),null)
  client.getKey(true).pin(old.server)
  domain='install'
  await client.acceptInvitation()
  assert.equal(posts,0)
  assert.equal(client.getKey(false).server,old.server)
})

test('offline, unpaired, identity and Android permission errors are separate', async t => {
  const local=localServer()
  let mode='offline'
  const client=setup(t, async (path, body) => {
    if (mode==='offline') throw new Error('connection refused')
    if (mode==='untrusted') return localServer().challenge(path)
    if (!body) return local.challenge(path)
    return {status:200, text:JSON.stringify({jsonrpc:'2.0',id:1,result:{isError:true,
      content:[{type:'text',text:JSON.stringify({code:'SMS_PERMISSION'})}]}})}
  })
  await assert.rejects(client.call('sms_recent',{}), /BRIDGE_UNPAIRED/)
  client.getKey(true).pin(local.server)
  await assert.rejects(client.call('sms_recent',{}), /BRIDGE_OFFLINE.*mcp__phone__open.*dev.shmx.smsbridge/)
  mode='untrusted'
  await assert.rejects(client.call('sms_recent',{}), /BRIDGE_IDENTITY/)
  mode='permission'
  await assert.rejects(client.call('sms_recent',{}), /短信读取权限/)
})

test('the prompt provides a bounded recovery policy with explicit stop conditions', () => {
  let policy
  installRecovery({inject(deps, register) {
    assert.deepEqual(deps,['systemPrompt'])
    register({systemPrompt:{section(p){policy=p}}})
  }})
  assert.equal(policy.interpolate,false)
  assert.ok(!policy.complete)
  for (const word of ['BRIDGE_OFFLINE','mcp__phone__open','mcp__phone__screen','mcp__phone__tap','dev.shmx.smsbridge','一次','不能代为','配对']) {
    assert.ok(policy.text.includes(word))
  }
})

test('pending identity permits only ping, never wake-up or disclosure before approval', async t => {
  const local=localServer()
  let mode='offline'
  const sent=[]
  const client=setup(t, async (path,body) => {
    if (mode==='offline') throw new Error('connection refused')
    if (!body) return local.challenge(path)
    sent.push(JSON.parse(body).method)
    if (mode==='denied') return {status:401,text:''}
    const result = sent.at(-1)==='ping' ? {} : {content:[{type:'text',text:'OK'}]}
    return {status:200,text:JSON.stringify({jsonrpc:'2.0',id:1,result})}
  })
  client.getKey(true).pin(local.server,true)
  await assert.rejects(client.call('sms_search',{keywords:'private'}), /BRIDGE_UNPAIRED/)
  mode='denied'
  await assert.rejects(client.call('sms_search',{keywords:'private'}), /BRIDGE_AUTH/)
  assert.deepEqual(sent,['ping'])
  assert.equal(client.getKey(false).pending,true)
  mode='approved'
  assert.equal(await client.call('sms_search',{keywords:'private'}),'OK')
  assert.deepEqual(sent,['ping','ping','tools/call'])
  assert.equal(client.getKey(false).pending,false)
  mode='denied'
  await assert.rejects(client.call('device_status',{}), /BRIDGE_AUTH/)
  mode='offline'
  await assert.rejects(client.call('device_status',{}), /BRIDGE_UNPAIRED/)
})
