const value = process.env.PS_UPGRADE_SIGNER_SHA256 || ''
if (!/^[a-fA-F0-9]{64}$/.test(value)) {
  process.stderr.write('PS_UPGRADE_SIGNER_SHA256_REQUIRED\n')
  process.exit(1)
}
process.stdout.write(`PS_UPGRADE_SIGNER_SHA256="${value.toLowerCase()}"`)
