/**
 * copy-native.js - 将编译好的原生产物复制到 Electron 打包目录
 *
 * 打包（electron-builder.yml 的 extraResources）会把 native/*.node 复制到
 * 应用的 resources/native/，把 driver/*.sys|*.inf 复制到 resources/driver/，
 * 与 native_loader.ts 打包后的查找路径保持一致。
 */
const fs = require('fs')
const path = require('path')

// ---- N-API 原生模块 ----
const nativeSrc = path.join(__dirname, '..', '..', 'native', 'build', 'Release', 'personal_safer.node')
const brokerSrc = path.join(__dirname, '..', '..', 'native', 'build', 'Release', 'PersonalSaferBroker.exe')
const nativeDestDir = path.join(__dirname, '..', 'native')
const brokerDestDir = path.join(__dirname, '..', 'broker')

if (fs.existsSync(nativeSrc)) {
  fs.mkdirSync(nativeDestDir, { recursive: true })
  fs.copyFileSync(nativeSrc, path.join(nativeDestDir, 'personal_safer.node'))
  console.log('[copy-native] 已复制原生模块到:', path.join(nativeDestDir, 'personal_safer.node'))
} else {
  console.warn('[copy-native] 未找到原生模块，跳过:', nativeSrc)
  console.warn('[copy-native] 如需系统监控真实数据，请先在 src/native 下运行: npx node-gyp rebuild')
}

// ---- 内核驱动 (.sys/.inf) ----
if (fs.existsSync(brokerSrc)) {
  fs.mkdirSync(brokerDestDir, { recursive: true })
  fs.copyFileSync(brokerSrc, path.join(brokerDestDir, 'PersonalSaferBroker.exe'))
  console.log('[copy-native] SYSTEM broker service host:', path.join(brokerDestDir, 'PersonalSaferBroker.exe'))
} else {
  console.warn('[copy-native] SYSTEM broker service host not found:', brokerSrc)
}

// ---- IM text interception runtime ----
const productRoot = path.join(__dirname, '..', '..', '..')
const imSourceRoot = path.join(productRoot, 'build', 'im-hook')
const imStageRoot = path.join(__dirname, '..', 'im-package-source', 'im-hook')
for (const architecture of ['x86', 'x64']) {
  const source = path.join(imSourceRoot, architecture, 'Release', 'PersonalSaferImHook.dll')
  if (!fs.existsSync(source)) throw new Error(`[copy-native] IM Hook missing: ${source}`)
  const destination = path.join(imStageRoot, architecture, 'PersonalSaferImHook.dll')
  fs.mkdirSync(path.dirname(destination), { recursive: true })
  fs.copyFileSync(source, destination)
}
const helperSource = path.join(imSourceRoot, 'x86', 'Release', 'PersonalSaferImHookHost.exe')
if (!fs.existsSync(helperSource)) throw new Error(`[copy-native] IM Hook host missing: ${helperSource}`)
fs.copyFileSync(helperSource, path.join(imStageRoot, 'x86', 'PersonalSaferImHookHost.exe'))

const canonicalDriverDir = path.join(__dirname, '..', '..', '..', 'build', 'kernel', 'x64', 'Release')
const legacyDriverDir = path.join(__dirname, '..', '..', 'kernel', 'x64', 'Release')
const driverSrcDir = fs.existsSync(path.join(canonicalDriverDir, 'PersonalSafer.sys'))
  ? canonicalDriverDir
  : legacyDriverDir
const driverDestDir = path.join(__dirname, '..', 'driver')
const driverFiles = ['PersonalSafer.sys', 'PersonalSafer.inf']

const driverBuilt = fs.existsSync(path.join(driverSrcDir, 'PersonalSafer.sys'))
if (driverBuilt) {
  fs.mkdirSync(driverDestDir, { recursive: true })
  for (const f of driverFiles) {
    const s = path.join(driverSrcDir, f)
    if (fs.existsSync(s)) {
      const existing = fs.readdirSync(driverDestDir).find((name) => name.toLowerCase() === f.toLowerCase())
      if (existing) fs.unlinkSync(path.join(driverDestDir, existing))
      fs.copyFileSync(s, path.join(driverDestDir, f))
      console.log('[copy-native] 已复制驱动文件到:', path.join(driverDestDir, f))
    }
  }
  // 随包携带测试签名证书（sign-driver.ps1 生成于仓库根），供目标机自动信任
  const cerSrc = path.join(__dirname, '..', '..', '..', 'PersonalSafer-Test.cer')
  if (fs.existsSync(cerSrc)) {
    fs.copyFileSync(cerSrc, path.join(driverDestDir, 'PersonalSafer-Test.cer'))
    console.log('[copy-native] 已复制测试证书到:', path.join(driverDestDir, 'PersonalSafer-Test.cer'))
  } else {
    console.warn('[copy-native] 未找到测试证书（driver 将无法在目标机自动信任）:', cerSrc)
    console.warn('[copy-native] 请先运行 sign-driver.ps1 生成并签名')
  }
} else {
  console.warn('[copy-native] 未找到内核驱动，跳过:', driverSrcDir)
  console.warn('[copy-native] 如需随包携带驱动，请先运行: build_kernel.cmd')
}

// ---- Content scanning runtime (offline OCR) ----
const electronRoot = path.join(__dirname, '..')
const dependencyRoot = path.join(electronRoot, 'node_modules')
const scanRuntimeRoot = path.join(electronRoot, 'scan-runtime', 'node_modules')
const ocrRoot = path.join(electronRoot, 'ocr')
for (const packageName of [
  'tesseract.js',
  'tesseract.js-core',
  'wasm-feature-detect',
  'bmp-js',
  'is-url',
  'regenerator-runtime',
  'node-fetch',
  'whatwg-url',
  'webidl-conversions',
  'tr46',
  'zlibjs',
  'idb-keyval',
]) {
  const source = path.join(dependencyRoot, packageName)
  const destination = path.join(scanRuntimeRoot, packageName)
  if (!fs.existsSync(source)) throw new Error(`[copy-native] missing OCR runtime dependency: ${source}`)
  fs.rmSync(destination, { recursive: true, force: true })
  fs.mkdirSync(path.dirname(destination), { recursive: true })
  fs.cpSync(source, destination, { recursive: true, dereference: true })
}
fs.mkdirSync(ocrRoot, { recursive: true })
for (const language of ['eng', 'chi_sim']) {
  const source = path.join(dependencyRoot, '@tesseract.js-data', language, '4.0.0_best_int', `${language}.traineddata.gz`)
  if (!fs.existsSync(source)) throw new Error(`[copy-native] missing OCR language model: ${source}`)
  fs.copyFileSync(source, path.join(ocrRoot, `${language}.traineddata.gz`))
}
const sevenZipSource = path.join(dependencyRoot, '7zip-bin', 'win', 'x64', '7za.exe')
const toolsRoot = path.join(electronRoot, 'scan-runtime', 'tools')
if (!fs.existsSync(sevenZipSource)) throw new Error(`[copy-native] missing 7-Zip runtime: ${sevenZipSource}`)
fs.mkdirSync(toolsRoot, { recursive: true })
fs.copyFileSync(sevenZipSource, path.join(toolsRoot, '7za.exe'))
const pdfFontSource = path.join(dependencyRoot, 'pdfjs-dist', 'standard_fonts')
const pdfFontDestination = path.join(electronRoot, 'pdf-runtime', 'standard_fonts')
if (!fs.existsSync(pdfFontSource)) throw new Error(`[copy-native] missing PDF standard fonts: ${pdfFontSource}`)
fs.rmSync(pdfFontDestination, { recursive: true, force: true })
fs.mkdirSync(path.dirname(pdfFontDestination), { recursive: true })
fs.cpSync(pdfFontSource, pdfFontDestination, { recursive: true })
console.log('[copy-native] offline OCR runtime:', path.join(electronRoot, 'scan-runtime'))
