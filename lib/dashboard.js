const note = text => ({ type: 'text', tone: 'muted', text })
const callout = (text, tone = 'info') => ({ type: 'callout', text, tone })
const button = (label, action, main = false) => ({ label, action, style: main ? 'primary' : 'plain' })
const controls = (...items) => ({ type: 'actions', items })
const pairs = items => ({type:'keyValue', items:items.map(([label, value]) => ({label, value}))})
const refresh = button('刷新状态', 'check')
const launch = button('打开讯匣', 'open')
const link = button('发起配对', 'pair', true)

export function dashboard(state, message) {
  const { kind, code, info } = state
  const children = []
  if (kind === 'ready') {
    const enabled = new Set(Array.isArray(info.enabled) ? info.enabled : [])
    const access = (granted, module, ok) => !granted ? '未授权' : !enabled.has(module) ? '读取已关闭' : ok
    children.push(
      callout('已配对 · 连接验证通过', 'good'),
      pairs([
        ['短信', access(info.read_sms, 'SMS', info.include_sent === true ? '收件箱和已发送' : info.include_sent === false ? '仅收件箱' : '已开启')],
        ['通知读取', access(info.notification_access, 'NOTICES', info.listener_connected ? '监听中' : '等待连接')],
        ['通知历史', info.history_error ? '存储异常' : info.history ? '已开启' : '已关闭'],
        ['设备状态', enabled.has('STATUS') ? '已开启' : '已关闭'],
        ['使用统计', access(info.usage_access, 'STATUS', '已开启')],
        ['配对提醒', info.pair_alerts ? '允许' : '已关闭'],
      ]),
      controls(button('管理权限', 'open', true), refresh),
      note('权限由手机端管理。此页只读取连接和授权状态，不读取消息正文。')
    )
  } else if (kind === 'pending') {
    children.push(
      callout('待确认 · 两分钟内有效', 'warn'),
      pairs([['配对码', code]]),
      note('点「打开讯匣」或配对通知。核对两端的配对码，一致时再确认。'),
      controls(button('打开讯匣', 'open', true), refresh)
    )
  } else if (kind === 'offline') {
    children.push(callout('本机服务未连接', 'warn'),
      pairs([['配对身份', state.saved ? '本机已保存，待验证' : '未配对']]),
      note('在手机打开讯匣，点「启动服务」后再刷新。无需发送消息。'),
      controls(button('打开讯匣', 'open', true), refresh))
  } else if (kind === 'unverified') {
    children.push(callout('服务身份不匹配', 'bad'), note('已停止数据请求。请核对手机端安装来源，确认是本人重装或更换设备后再手动配对。'),
      controls(link, launch))
  } else if (kind === 'failed') {
    children.push(callout('暂时无法检查授权', 'warn'),note('确认手机端也已升级为讯匣 1.4，服务处于运行状态。'),controls(refresh, launch))
  } else {
    children.push(callout(kind === 'denied' ? '授权未生效或已解除' : '服务已响应 · 未配对', 'warn'),
      { type:'steps',items:[
        {label:'启动讯匣服务',status:'done'},
        {label:'从本页发起配对',status:'current'},
        {label:'在手机核对校验码并确认',status:'todo'}
      ]},controls(link,launch),controls(refresh))
  }
  if (message) children.push(callout(message))
  children.push(note('讯匣 1.4  ·  shmx-xunxia'))
  return {type:'stack',children}
}
