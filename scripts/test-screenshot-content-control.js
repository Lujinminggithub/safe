const assert = require('node:assert/strict')
const { readFileSync } = require('node:fs')
const { resolve } = require('node:path')

const root = resolve(__dirname, '..')
const controls = readFileSync(resolve(root, 'src/electron/main/modules/endpoint_controls.ts'), 'utf8')

assert.doesNotMatch(controls, /globalShortcut\.register/,
  'content-aware screenshot control must not swallow every shortcut')
assert.match(controls, /clipboard\.readImage\(\)/,
  'screenshot image must be read from the clipboard')
assert.match(controls, /adjudicateFile\(fileName, 'screenshot'/,
  'screenshot image must use the content adjudicator')
assert.match(controls, /forceInspection: true/,
  'temporary screenshots must not be bypassed as internal runtime files')
assert.match(controls, /ocrImageVariants: screenshotOcrVariants\(image\)/,
  'screenshots must include enlarged overlapping OCR bands for small text')
assert.match(controls, /matchCount > 0[\s\S]*screenshotConfig\.block && sensitive \? 'block' : 'audit'/,
  'clean screenshots must not be blocked')
assert.match(controls, /if \(screenshotContentHandled\) return[\s\S]*config\.blockImages && snapshot\.hasImage/,
  'a screenshot verdict must not fall through to the generic image-block rule')
assert.match(controls, /clearClipboardIfCurrent\(snapshot\.sequence\)/,
  'a sensitive screenshot must be cleared atomically')

console.log('screenshot content-control tests passed')
