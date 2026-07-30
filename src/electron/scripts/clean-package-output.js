const fs = require('fs')
const path = require('path')

const unpacked = path.resolve(__dirname, '..', '..', '..', 'dist', 'win-unpacked')
fs.rmSync(unpacked, { recursive: true, force: true })
console.log(`[clean-package-output] removed stale directory: ${unpacked}`)

const electronOutput = path.resolve(__dirname, '..', 'dist-electron')
fs.rmSync(electronOutput, { recursive: true, force: true })
console.log(`[clean-package-output] removed stale directory: ${electronOutput}`)
