import { BrowserWindow, screen } from 'electron'

export interface DlpTipPayload {
  title: string
  message: string
  durationSeconds?: number
}

let tipWindow: BrowserWindow | null = null

function tipHtml(payload: DlpTipPayload): string {
  const data = JSON.stringify({
    title: String(payload.title || 'DLP 拦截提示'),
    message: String(payload.message || '操作已被安全策略阻止。'),
    durationSeconds: Math.min(Math.max(Number(payload.durationSeconds) || 30, 1), 300),
  }).replace(/</g, '\\u003c')
  return `<!doctype html>
<html lang="zh-CN"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<style>
*{box-sizing:border-box}html,body{width:100%;height:100%;margin:0;overflow:hidden;background:transparent;font-family:"Microsoft YaHei UI","Segoe UI",sans-serif;letter-spacing:0}
.tip{height:100%;display:grid;grid-template-rows:auto 1fr auto;border:1px solid #48566b;border-top:3px solid #d95d68;border-radius:6px;background:#151d2b;color:#e6edf5;box-shadow:0 12px 36px rgba(0,0,0,.46)}
header{min-height:48px;display:grid;grid-template-columns:26px minmax(0,1fr) 32px;align-items:center;gap:9px;padding:0 11px 0 13px;border-bottom:1px solid #29354a}
.mark{width:23px;height:23px;display:grid;place-items:center;border-radius:50%;background:#b94551;color:#fff;font-size:14px;font-weight:700}
h1{margin:0;font-size:14px;font-weight:650;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
button{width:32px;height:32px;padding:0;border:0;background:transparent;color:#aab6c5;font-size:22px;line-height:1;cursor:pointer}button:hover{color:#fff}button:focus-visible{outline:2px solid #59c2df;outline-offset:0}
main{min-height:0;padding:13px 16px 9px;color:#c9d3df;font-size:12px;line-height:1.55;overflow-wrap:anywhere;overflow:auto;white-space:pre-wrap}
footer{height:34px;display:flex;align-items:center;justify-content:space-between;padding:0 15px;border-top:1px solid #29354a;background:#111927;color:#8fa0b3;font-size:11px}
.bar{position:absolute;left:0;bottom:0;height:2px;background:#59c2df;animation:drain linear forwards}
@keyframes drain{from{width:100%}to{width:0}}
</style></head><body><section class="tip" role="alert" aria-live="assertive">
<header><span class="mark" aria-hidden="true">!</span><h1 id="title"></h1><button type="button" title="关闭" aria-label="关闭">×</button></header>
<main id="message"></main><footer><span>PersonalSafer</span><span id="countdown"></span></footer><div class="bar"></div>
</section><script>
const payload=${data};let remaining=payload.durationSeconds;
document.getElementById('title').textContent=payload.title;document.getElementById('message').textContent=payload.message;
const countdown=document.getElementById('countdown');const render=()=>countdown.textContent=remaining+' 秒后自动关闭';render();
document.querySelector('.bar').style.animationDuration=payload.durationSeconds+'s';
document.querySelector('button').addEventListener('click',()=>window.close());
const timer=setInterval(()=>{remaining-=1;render();if(remaining<=0){clearInterval(timer);window.close()}},1000);
</script></body></html>`
}

function positionTip(window: BrowserWindow): void {
  const { workArea } = screen.getPrimaryDisplay()
  const [width, height] = window.getSize()
  window.setPosition(workArea.x + workArea.width - width - 16,
    workArea.y + workArea.height - height - 16, false)
}

export function showDlpTip(payload: DlpTipPayload): void {
  if (tipWindow && !tipWindow.isDestroyed()) tipWindow.destroy()
  tipWindow = new BrowserWindow({
    width: 410,
    height: 190,
    show: false,
    frame: false,
    transparent: true,
    resizable: false,
    minimizable: false,
    maximizable: false,
    fullscreenable: false,
    skipTaskbar: true,
    alwaysOnTop: true,
    autoHideMenuBar: true,
    webPreferences: {
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
    },
  })
  tipWindow.setMenu(null)
  tipWindow.setAlwaysOnTop(true, 'status')
  tipWindow.setVisibleOnAllWorkspaces(true, { visibleOnFullScreen: true })
  tipWindow.once('closed', () => { tipWindow = null })
  tipWindow.webContents.once('did-finish-load', () => {
    if (!tipWindow || tipWindow.isDestroyed()) return
    positionTip(tipWindow)
    tipWindow.showInactive()
  })
  void tipWindow.loadURL(`data:text/html;charset=UTF-8,${encodeURIComponent(tipHtml(payload))}`)
}

export function closeDlpTip(): void {
  if (tipWindow && !tipWindow.isDestroyed()) tipWindow.destroy()
  tipWindow = null
}
