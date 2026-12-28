import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign } from 'node:crypto'
import { chmodSync, lstatSync, mkdirSync, readFileSync, writeFileSync, renameSync, unlinkSync } from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'

// Never persist keys in the installed bundle, shared storage or a chat session.
export function identity(dir = join(homedir(), '.local', 'state', 'dsh-go-bridge'), create = false) {
  const path = join(dir, 'identity.pem')
  const pin = join(dir, 'bridge.pub')
  const pendingFile = join(dir, 'pending.pub')
  if (create) {
    mkdirSync(dir, { recursive: true, mode: 0o700 })
    if (!lstatSync(dir).isDirectory()) throw new Error('无法使用本机引擎的私有目录')
    chmodSync(dir, 0o700)
    if (!lstatSync(path, { throwIfNoEntry: false })) {
      const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' })
      writeFileSync(path, privateKey.export({ format: 'pem', type: 'pkcs8' }), { flag: 'wx', mode: 0o600 })
    }
  }
  const folder = lstatSync(dir, { throwIfNoEntry: false })
  if (!folder) return null
  if (!folder.isDirectory()) throw new Error('配对目录无效')
  const info = lstatSync(path, { throwIfNoEntry: false })
  if (!info) return null
  if (!info.isFile() || info.nlink !== 1 || info.size > 1024) throw new Error('本机配对文件无效')
  const key = createPrivateKey(readFileSync(path))
  const der = createPublicKey(key).export({ type: 'spki', format: 'der' })
  if (key.asymmetricKeyType !== 'ec' || key.asymmetricKeyDetails.namedCurve !== 'prime256v1') throw new Error('配对密钥类型不符')
  const pending = !!lstatSync(pendingFile, {throwIfNoEntry:false})
  const selected = pending ? pendingFile : pin
  const pinInfo = lstatSync(selected, {throwIfNoEntry:false})
  if (pinInfo && (!pinInfo.isFile() || pinInfo.size !== 91)) throw new Error('设备标识无效')
  const server = pinInfo ? readFileSync(selected) : null
  const code = server && createHash('sha256').update(der).update(server).digest('hex').slice(0, 12).toUpperCase().match(/.{4}/g).join(' ')
  return {
    publicKey: der.toString('base64'), code, server: server?.toString('base64'),
    pending,
    pin(serverKey, awaitApproval = false) {
      const target = awaitApproval ? pendingFile : pin
      const temp = target + '.' + process.pid + '.tmp'
      writeFileSync(temp, Buffer.from(serverKey, 'base64'), {flag:'wx', mode:0o600})
      renameSync(temp, target)
      if (!awaitApproval && lstatSync(pendingFile, {throwIfNoEntry:false})?.isFile() &&
          readFileSync(pendingFile).toString('base64') === serverKey) unlinkSync(pendingFile)
    },
    authorize(path, nonce, body) {
      const text = ['DSH-Bridge/1', 'POST', path, nonce, body].join('\n')
      return 'DSH-Bridge ' + nonce + '.' + sign('sha256', Buffer.from(text), key).toString('base64url')
    },
  }
}
