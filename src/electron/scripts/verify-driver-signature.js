const { execFileSync } = require('child_process')
const fs = require('fs')
const path = require('path')

const driverPath = path.join(__dirname, '..', 'driver', 'PersonalSafer.sys')
const testCertificatePath = path.join(__dirname, '..', 'driver', 'PersonalSafer-Test.cer')
const escapedPath = driverPath.replace(/'/g, "''")
const escapedCertificatePath = testCertificatePath.replace(/'/g, "''")
const signature = JSON.parse(execFileSync(
  'powershell.exe',
  [
    '-NoProfile',
    '-Command',
    `$signature = Get-AuthenticodeSignature -LiteralPath '${escapedPath}'; ` +
      `$expected = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2('${escapedCertificatePath}'); ` +
      `[PSCustomObject]@{ Status = [string]$signature.Status; StatusMessage = $signature.StatusMessage; SignerThumbprint = $signature.SignerCertificate.Thumbprint; ExpectedThumbprint = $expected.Thumbprint } | ConvertTo-Json -Compress`
  ],
  { encoding: 'utf8' }
))

const status = signature.Status
const signerMatches = signature.SignerThumbprint &&
  signature.SignerThumbprint.toUpperCase() === signature.ExpectedThumbprint.toUpperCase()
const pinnedUntrustedRoot = status === 'UnknownError' &&
  signerMatches &&
  /root certificate which is not trusted/i.test(signature.StatusMessage || '')

if (status !== 'Valid' && !pinnedUntrustedRoot) {
  throw new Error(
    `Refusing to package kernel driver with signature status: ${status || 'Unknown'} ` +
    `(signer=${signature.SignerThumbprint || 'missing'})`
  )
}

const image = fs.readFileSync(driverPath)
const peOffset = image.readUInt32LE(0x3c)
const optionalHeaderOffset = peOffset + 24
const forceIntegrity = 0x0080
const dllCharacteristics = image.readUInt16LE(optionalHeaderOffset + 0x46)
if ((dllCharacteristics & forceIntegrity) === 0) {
  throw new Error('Refusing to package a driver without IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY')
}

console.log(`[verify-driver-signature] Driver signature: ${status}${pinnedUntrustedRoot ? ' (pinned test signer)' : ''}`)
console.log('[verify-driver-signature] Driver image: Force Integrity')
