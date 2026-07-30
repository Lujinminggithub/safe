const { app, BrowserWindow } = require('electron')
const { mkdirSync, writeFileSync } = require('fs')
const { dirname, resolve } = require('path')

app.whenReady().then(async () => {
  const modulePath = process.env.PS_DLP_TIP_MODULE
  const outputPath = process.env.PS_DLP_TIP_SCREENSHOT
  if (!modulePath || !outputPath) throw new Error('tip module and screenshot path are required')
  const { showDlpTip } = require(modulePath)
  showDlpTip({
    title: '敏感文件传输已拦截',
    message: 'PersonalSafer 检测到敏感内容并阻止了文件传输：C:\\Users\\Administrator\\Desktop\\1.png | CHANNEL vmware | DIRECTION outbound',
    durationSeconds: 30,
  })
  await new Promise((resolveDelay) => setTimeout(resolveDelay, 1000))
  const tip = BrowserWindow.getAllWindows().find((window) => window.getSize()[0] === 410)
  if (!tip) throw new Error('DLP tip window was not created')
  const image = await tip.webContents.capturePage()
  mkdirSync(dirname(resolve(outputPath)), { recursive: true })
  writeFileSync(resolve(outputPath), image.toPNG())
  tip.destroy()
  showDlpTip({ title: '自动关闭验证', message: '倒计时结束后关闭', durationSeconds: 1 })
  await new Promise((resolveDelay) => setTimeout(resolveDelay, 1600))
  if (BrowserWindow.getAllWindows().some((window) => !window.isDestroyed())) {
    throw new Error('DLP tip did not close after its countdown')
  }
  app.exit(0)
})

process.on('unhandledRejection', (error) => {
  process.stderr.write(`${error?.stack || error}\n`)
  app.exit(1)
})
