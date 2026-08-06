const { strict: assert } = require('assert')
const { existsSync } = require('fs')
const { join, resolve } = require('path')

const root = resolve(__dirname, '..')
const addonPath = [
  join(root, 'src/native/build/Release/personal_safer.node'),
  join(root, 'src/native/build/Debug/personal_safer.node'),
].find(existsSync)

assert(addonPath, 'native addon must be built before testing the EDR record decoder')
const decoder = require(addonPath).edr?.event_reader?.decodeEventPayload
assert.equal(typeof decoder, 'function', 'decodeEventPayload native export is missing')

function record(type, body = Buffer.alloc(0), flags = 0) {
  const value = Buffer.alloc(8 + body.length)
  value.writeUInt16LE(type, 0)
  value.writeUInt16LE(flags, 2)
  value.writeUInt32LE(value.length, 4)
  body.copy(value, 8)
  return value
}

function actor(pid = 42, createTime = 1234n) {
  const body = Buffer.alloc(24)
  body.writeUInt32LE(pid, 0)
  body.writeUInt32LE(7, 4)
  body.writeBigUInt64LE(createTime, 8)
  body.writeBigUInt64LE(4321n, 16)
  return record(1, body)
}

function utf16(type, value, encoding = 1, byteLength = undefined) {
  const bytes = Buffer.from(value, 'utf16le')
  const body = Buffer.alloc(4 + bytes.length)
  body.writeUInt16LE(encoding, 0)
  body.writeUInt16LE(byteLength === undefined ? bytes.length : byteLength, 2)
  bytes.copy(body, 4)
  return record(type, body)
}

const decoded = decoder(Buffer.concat([
  actor(),
  utf16(2, 'C:\\Windows\\System32\\cmd.exe'),
  record(0x7fff, Buffer.from([1, 2, 3, 4])),
]))
assert.equal(decoded.unknownRecordCount, 1)
assert.equal(decoded.records.length, 2)
assert.deepEqual(decoded.records[0], {
  type: 1,
  flags: 0,
  kind: 'actor',
  processId: 42,
  parentProcessId: 7,
  processCreateTime100ns: '1234',
  parentCreateTime100ns: '4321',
})
assert.equal(decoded.records[1].kind, 'image_path')
assert.equal(decoded.records[1].value, 'C:\\Windows\\System32\\cmd.exe')

assert.throws(() => decoder(Buffer.from([1, 0, 0, 0])), /EDR_EVENT_RECORD_INVALID/)
assert.throws(() => decoder(Buffer.concat([actor(), actor()])), /duplicate record/)
assert.throws(() => decoder(utf16(2, 'A', 1, 1)), /UTF-16 byte length/)
assert.throws(() => decoder(utf16(2, 'A', 2)), /UTF-16 encoding/)

const overrun = record(0x7fff, Buffer.from([1, 2]))
overrun.writeUInt32LE(overrun.length + 1, 4)
assert.throws(() => decoder(overrun), /record bounds/)

const actorWithTrailingByte = record(1, Buffer.concat([actor().subarray(8), Buffer.from([0])]))
assert.throws(() => decoder(actorWithTrailingByte), /actor size/)

process.stdout.write('EDR record decoder tests passed.\n')
