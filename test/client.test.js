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
import { openXunxia } from '../lib/open.js'
import { readFileSync } from 'node:fs'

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
    if (path === '/mcp') return {status:403, text:''}
    assert.equal(path, '/plugin/pair')
    assert.equal(body, client.getKey(false).publicKey + ':' + local.server)
    return {status: 200, text: 'pending'}
  })
  const panel = installPanel({panel: (_, value) => { reg = value }}, client)
  t.after(() => panel.dispose())
  assert.match((await reg.view()).children[0].text, /未配对/)
  assert.deepEqual(await reg.actions.pair().result(AbortSignal.timeout(3000)), {toast:'请在讯匣核对配对码'})
  const code = client.getKey(false).code
  assert.match(code, /^[0-9A-F]{4} [0-9A-F]{4} [0-9A-F]{4}$/)
  assert.equal((await reg.view()).children.find(n => n.type === 'keyValue').items[0].value, code)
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
    if (body === undefined) return local.challenge(path, path.includes('install=1') ? 'install' : 'server')
    if (path === '/mcp') return {status:403, text:''}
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
  assert.equal((await panel.view()).children.find(n => n.type === 'keyValue').items[0].value,client.getKey(false).code)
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
  await assert.rejects(client.call('sms_recent',{}), /XUNXIA_UNPAIRED/)
  client.getKey(true).pin(local.server)
  await assert.rejects(client.call('sms_recent',{}), /XUNXIA_OFFLINE.*mcp__phone__open.*dev.shmx.smsbridge/)
  mode='untrusted'
  await assert.rejects(client.call('sms_recent',{}), /XUNXIA_IDENTITY/)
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
  for (const word of ['XUNXIA_OFFLINE','mcp__phone__open','mcp__phone__screen','mcp__phone__tap','dev.shmx.smsbridge','一次','不得自行授权','配对']) {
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
  await assert.rejects(client.call('sms_search',{keywords:'private'}), /XUNXIA_UNPAIRED/)
  mode='denied'
  await assert.rejects(client.call('sms_search',{keywords:'private'}), /XUNXIA_AUTH/)
  assert.deepEqual(sent,['ping'])
  assert.equal(client.getKey(false).pending,true)
  mode='approved'
  assert.equal(await client.call('sms_search',{keywords:'private'}),'OK')
  assert.deepEqual(sent,['ping','ping','tools/call'])
  assert.equal(client.getKey(false).pending,false)
  mode='denied'
  await assert.rejects(client.call('device_status',{}), /XUNXIA_AUTH/)
  mode='offline'
  await assert.rejects(client.call('device_status',{}), /XUNXIA_UNPAIRED/)
})

test('the manifest, patch and page IDs cannot collide with the DSH Go bridge', () => {
  const manifest = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'))
  const patch = readFileSync(new URL('../cordis.patch.yml', import.meta.url), 'utf8')
  assert.equal(manifest.name, 'shmx-xunxia')
  assert.ok(patch.includes('id: ' + manifest.name) && patch.includes('name: ' + manifest.name))
  assert.ok(!patch.includes('dsh-go-bridge'))
  const c = manifest.dshGo.contributes
  const page = c.panels[0]
  assert.equal(c['composer.tools'][0].panel, page.id)
  assert.equal(c['composer.strip'][0].panel, page.id)
  assert.equal(c['settings.items'][0].panel, page.id)
  assert.deepEqual(new Set(page.placement), new Set(['features','plugin','chat.panel','session.tab']))
})

test('the live dashboard reads only access flags, even with status tools turned off', async t => {
  let panel, reads = 0, opens = 0
  const client = {
    getKey: () => ({server:'test'}),
    async rpc(method, params) {
      reads++
      assert.equal(method, 'xunxia/status')
      assert.deepEqual(params, {})
      return {
        enabled:['SMS','NOTICES'], read_sms:true, notification_access:true,
        listener_connected:true, history:false, usage_access:false, pair_alerts:true,
        extra:'ignored private field'
      }
    },
  }
  const session = installPanel({panel(id, p){assert.equal(id, 'dashboard');panel = p}}, client, () => {
    opens++
    return null
  })
  t.after(()=>session.dispose())
  assert.equal(typeof panel.data, 'function')
  const [v] = await Promise.all([panel.view(),panel.view()])
  assert.equal(reads, 1)
  assert.match(v.children[0].text,/已配对/)
  assert.ok(!JSON.stringify(v).includes('ignored private field'))
  const flags = Object.fromEntries(v.children[1].items.map(pair => [pair.label, pair.value]))
  assert.equal(flags['短信'], '已开启')
  assert.equal(flags['通知读取'], '监听中')
  assert.equal(flags['使用统计'], '未授权')
  assert.equal(flags['设备状态'], '已关闭')
  assert.deepEqual(panel.actions.check(),{refresh:'dashboard'})
  await panel.view()
  assert.equal(reads, 2)
  assert.equal(opens, 0)
})

test('rejecting a pending request clears the strip and never transmits query terms', async t => {
  const local = localServer()
  let status = 403
  const methods = []
  const client = setup(t, async (path,body) => {
    if (!body) return local.challenge(path)
    assert.ok(!body.includes('private'))
    methods.push(JSON.parse(body).method)
    return {status,text:''}
  })
  client.getKey(true).pin(local.server,true)
  let panel, feed, last
  const session = installPanel({panel(_,p){panel=p},strip(_,f){feed=f}},client)
  t.after(()=>session.dispose())
  feed({},v=>{last=v})
  const v = await panel.view()
  assert.ok(last.text.includes(v.children.find(n=>n.type === 'keyValue').items[0].value))
  await assert.rejects(client.call('sms_search',{keywords:'private'}),/XUNXIA_PENDING/)
  status = 401
  panel.actions.check()
  assert.match((await panel.view()).children[0].text,/未生效/)
  assert.equal(last,null)
  assert.deepEqual(methods,['ping','ping','ping'])
})

test('an offline retry stops and cannot schedule another wake within two minutes', async t => {
  const client = setup(t, async ()=>{throw new Error('offline')})
  client.getKey(true).pin(localServer().server)
  await assert.rejects(client.call('sms_recent', {}), /XUNXIA_OFFLINE/)
  await assert.rejects(client.call('notification_list', {}), /XUNXIA_STOP/)
  client.lastWake -= 120001
  await assert.rejects(client.call('sms_recent', {}), /XUNXIA_OFFLINE/)
})

test('the open button is explicit, fixed to Xunxia and respects a refused call', async t => {
  const inputs = []
  let panel
  const session = installPanel({panel(_,p){panel=p}},{
    getKey:()=>null, available:()=>false, acceptInvitation:()=>null
  },()=>({async execute(input) {
    inputs.push(input)
    return {results:[{callId:input.calls[0].id, result:{isError:true,content:'fixture screen'}}]}
  }}))
  t.after(()=>session.dispose())
  await session.onInstall()
  await panel.view()
  assert.equal(inputs.length, 0)
  const signal = AbortSignal.timeout(5000)
  const result = await panel.actions.open().result(signal)
  assert.deepEqual(result, {toast:'请点通知或手动打开讯匣'})
  assert.equal(inputs.length, 1)
  assert.equal(inputs[0].calls.length, 1)
  const call = inputs[0].calls[0]
  assert.equal(call.name,'mcp__phone__open')
  assert.deepEqual(JSON.parse(call.arguments),{app:'dev.shmx.smsbridge'})
  assert.ok(!JSON.stringify(await panel.view()).includes('fixture screen'))
  assert.equal(await openXunxia(null,signal),false)
  assert.equal(await openXunxia({execute:async()=>{throw new Error('unavailable')}},signal),false)
})
