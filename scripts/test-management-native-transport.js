const { readFileSync } = require('node:fs')
const { join } = require('node:path')

const root = join(__dirname, '..')
const source = readFileSync(join(root, 'src', 'native', 'src', 'broker', 'management_transport.cpp'), 'utf8')
const entry = readFileSync(join(root, 'src', 'native', 'src', 'native_entry.cpp'), 'utf8')
const gyp = readFileSync(join(root, 'src', 'native', 'binding.gyp'), 'utf8')
const loader = readFileSync(join(root, 'src', 'electron', 'main', 'modules', 'native_loader.ts'), 'utf8')
const enrollment = readFileSync(join(root, 'src', 'electron', 'main', 'modules', 'agent_enrollment.ts'), 'utf8')
const pinnedHttps = readFileSync(join(root, 'src', 'electron', 'main', 'modules', 'pinned_https.ts'), 'utf8')

function requireText(haystack, needle, message) {
  if (!haystack.includes(needle)) throw new Error(message)
}

requireText(source, 'Napi::AsyncWorker', 'management HTTP must not block the broker event loop')
requireText(source, 'WINHTTP_OPTION_CLIENT_CERT_CONTEXT', 'client certificate is not bound to WinHTTP')
requireText(source, 'CERT_SYSTEM_STORE_LOCAL_MACHINE', 'client certificate must come from LocalMachine')
requireText(source, 'WINHTTP_OPTION_SECURITY_FLAGS', 'strict TLS security flags are not enforced')
requireText(source, 'SECURITY_FLAG_IGNORE_UNKNOWN_CA', 'private management CA is not allowed before pin verification')
if (source.includes('SECURITY_FLAG_IGNORE_CERT_CN_INVALID') || source.includes('SECURITY_FLAG_IGNORE_CERT_DATE_INVALID')) {
  throw new Error('management transport must not ignore hostname or certificate validity errors')
}
requireText(source, 'WINHTTP_CALLBACK_STATUS_SECURE_FAILURE', 'TLS failures must be observable')
requireText(source, 'WinHttpQueryOption(request, WINHTTP_OPTION_SERVER_CERT_CONTEXT', 'server certificate is not inspected')
requireText(source, 'CertGetCertificateChain', 'server trust anchor chain pinning is missing')
requireText(entry, 'InitManagementTransportAddon', 'native management transport is not exported')
requireText(gyp, 'management_transport.cpp', 'native management transport is not built')
requireText(gyp, 'winhttp.lib', 'WinHTTP import library is missing')
requireText(loader, 'management_transport?', 'Electron native transport contract is missing')
requireText(enrollment, 'trustAnchorSha256', 'enrollment trust anchor pin is missing')
requireText(enrollment, 'postPinnedJson', 'enrollment does not use the pinned HTTPS transport')
requireText(pinnedHttps, 'checkServerIdentity', 'enrollment does not enforce the server hostname')
requireText(pinnedHttps, 'parsed.verify(parsedIssuer.publicKey)', 'enrollment does not verify the certificate chain')

console.log('management native transport contract passed')
