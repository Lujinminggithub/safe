const required = (name, error) => {
  if (typeof process.env[name] !== 'string' || process.env[name].trim() === '') throw new Error(error)
}
required('CSC_LINK', 'CSC_LINK_REQUIRED')
required('CSC_KEY_PASSWORD', 'CSC_KEY_PASSWORD_REQUIRED')
required('PS_UPGRADE_SIGNING_KEY_PATH', 'PS_UPGRADE_SIGNING_KEY_PATH_REQUIRED')
required('PS_UPGRADE_PUBLIC_KEY_PATH', 'PS_UPGRADE_PUBLIC_KEY_PATH_REQUIRED')
required('PS_UPGRADE_SIGNING_KEY_ID', 'PS_UPGRADE_SIGNING_KEY_ID_REQUIRED')
if (!/^[a-fA-F0-9]{64}$/.test(process.env.PS_UPGRADE_SIGNER_SHA256 || '')) {
  throw new Error('PS_UPGRADE_SIGNER_SHA256_REQUIRED')
}
console.log('[upgrade-signing] Authenticode and trusted upgrade signing inputs are present')
