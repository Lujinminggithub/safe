const fs = require('node:fs')
const path = require('node:path')
const zlib = require('node:zlib')

const electronRoot = path.resolve(__dirname, '..')
const publicDir = path.join(electronRoot, 'public')
const buildDir = path.join(electronRoot, 'build')

function crc32(buffer) {
  let crc = 0xffffffff
  for (const byte of buffer) {
    crc ^= byte
    for (let bit = 0; bit < 8; bit += 1) {
      crc = (crc >>> 1) ^ (0xedb88320 & -(crc & 1))
    }
  }
  return (crc ^ 0xffffffff) >>> 0
}

function pngChunk(type, data) {
  const typeBuffer = Buffer.from(type, 'ascii')
  const chunk = Buffer.alloc(12 + data.length)
  chunk.writeUInt32BE(data.length, 0)
  typeBuffer.copy(chunk, 4)
  data.copy(chunk, 8)
  chunk.writeUInt32BE(crc32(Buffer.concat([typeBuffer, data])), 8 + data.length)
  return chunk
}

function pointInPolygon(x, y, polygon) {
  let inside = false
  for (let i = 0, j = polygon.length - 1; i < polygon.length; j = i, i += 1) {
    const [xi, yi] = polygon[i]
    const [xj, yj] = polygon[j]
    if ((yi > y) !== (yj > y) && x < ((xj - xi) * (y - yi)) / (yj - yi) + xi) {
      inside = !inside
    }
  }
  return inside
}

function distanceToSegment(px, py, ax, ay, bx, by) {
  const dx = bx - ax
  const dy = by - ay
  const lengthSquared = dx * dx + dy * dy
  const t = lengthSquared === 0
    ? 0
    : Math.max(0, Math.min(1, ((px - ax) * dx + (py - ay) * dy) / lengthSquared))
  return Math.hypot(px - (ax + t * dx), py - (ay + t * dy))
}

function renderIcon(size) {
  const scale = 4
  const shield = [[0.5, 0.055], [0.86, 0.18], [0.82, 0.61], [0.68, 0.81], [0.5, 0.945], [0.32, 0.81], [0.18, 0.61], [0.14, 0.18]]
  const innerShield = [[0.5, 0.12], [0.79, 0.22], [0.76, 0.58], [0.64, 0.75], [0.5, 0.86], [0.36, 0.75], [0.24, 0.58], [0.21, 0.22]]
  const checkSegments = [
    [0.31, 0.5, 0.45, 0.64],
    [0.45, 0.64, 0.7, 0.36],
  ]
  const pixels = Buffer.alloc(size * size * 4)

  for (let y = 0; y < size; y += 1) {
    for (let x = 0; x < size; x += 1) {
      let red = 0
      let green = 0
      let blue = 0
      let alpha = 0
      for (let sy = 0; sy < scale; sy += 1) {
        for (let sx = 0; sx < scale; sx += 1) {
          const nx = (x + (sx + 0.5) / scale) / size
          const ny = (y + (sy + 0.5) / scale) / size
          let color = null
          if (pointInPolygon(nx, ny, shield)) color = [16, 65, 70, 255]
          if (pointInPolygon(nx, ny, innerShield)) color = [19, 151, 126, 255]
          if (checkSegments.some(([ax, ay, bx, by]) =>
            distanceToSegment(nx, ny, ax, ay, bx, by) <= 0.052)) {
            color = [245, 250, 248, 255]
          }
          if (color) {
            red += color[0]
            green += color[1]
            blue += color[2]
            alpha += color[3]
          }
        }
      }
      const samples = scale * scale
      const offset = (y * size + x) * 4
      if (alpha > 0) {
        pixels[offset] = Math.round(red / samples)
        pixels[offset + 1] = Math.round(green / samples)
        pixels[offset + 2] = Math.round(blue / samples)
        pixels[offset + 3] = Math.round(alpha / samples)
      }
    }
  }
  return pixels
}

function createPng(size) {
  const header = Buffer.alloc(13)
  header.writeUInt32BE(size, 0)
  header.writeUInt32BE(size, 4)
  header[8] = 8
  header[9] = 6

  const pixels = renderIcon(size)
  const scanlines = Buffer.alloc(size * (1 + size * 4))
  for (let y = 0; y < size; y += 1) {
    const rowStart = y * (1 + size * 4)
    scanlines[rowStart] = 0
    pixels.copy(scanlines, rowStart + 1, y * size * 4, (y + 1) * size * 4)
  }
  return Buffer.concat([
    Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]),
    pngChunk('IHDR', header),
    pngChunk('IDAT', zlib.deflateSync(scanlines, { level: 9 })),
    pngChunk('IEND', Buffer.alloc(0)),
  ])
}

function createIco(images) {
  const directorySize = 6 + images.length * 16
  const header = Buffer.alloc(directorySize)
  header.writeUInt16LE(0, 0)
  header.writeUInt16LE(1, 2)
  header.writeUInt16LE(images.length, 4)

  let imageOffset = directorySize
  images.forEach(({ size, png }, index) => {
    const entryOffset = 6 + index * 16
    header[entryOffset] = size >= 256 ? 0 : size
    header[entryOffset + 1] = size >= 256 ? 0 : size
    header.writeUInt16LE(1, entryOffset + 4)
    header.writeUInt16LE(32, entryOffset + 6)
    header.writeUInt32LE(png.length, entryOffset + 8)
    header.writeUInt32LE(imageOffset, entryOffset + 12)
    imageOffset += png.length
  })

  return Buffer.concat([header, ...images.map(({ png }) => png)])
}

fs.mkdirSync(publicDir, { recursive: true })
fs.mkdirSync(buildDir, { recursive: true })
const icoSizes = [16, 20, 24, 32, 40, 48, 64, 128, 256]
const icoImages = icoSizes.map((size) => ({ size, png: createPng(size) }))
const trayPng = createPng(64)
const appPng = createPng(512)
fs.writeFileSync(path.join(publicDir, 'tray-icon.png'), trayPng)
fs.writeFileSync(path.join(publicDir, 'app-icon.png'), appPng)
fs.writeFileSync(path.join(buildDir, 'icon.png'), appPng)
fs.writeFileSync(path.join(buildDir, 'icon.ico'), createIco(icoImages))
console.log(`[generate-icons] Generated 512px app icon and ${icoSizes.length}-size Windows ICO`)
