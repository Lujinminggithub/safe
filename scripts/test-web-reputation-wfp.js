const { strict: assert } = require('node:assert')
const { readFileSync } = require('node:fs')
const { join, resolve } = require('node:path')

const root = resolve(__dirname, '..')
const read = (...parts) => readFileSync(join(root, ...parts), 'utf8')

function main() {
  const shared = read('src', 'kernel', 'common', 'shared_types.h')
  const nativeShared = read('src', 'native', 'src', 'dlp', 'ps_shared.h')
  const policy = read('src', 'kernel', 'policy', 'policy_engine.c')
  const ale = read('src', 'kernel', 'network', 'ale_auth.c')
  const manager = read('src', 'native', 'src', 'dlp', 'policy_manager.cpp')
  const store = read('src', 'electron', 'main', 'modules', 'policy_store.ts')
  for (const source of [shared, nativeShared]) {
    assert(source.includes('BlockedIpPrefixCount'), 'kernel policy omits blocked IP prefixes')
    assert(source.includes('QuicFallbackBlock'), 'kernel policy omits explicit QUIC fallback mode')
  }
  assert(policy.includes('PolicyEngineShouldBlockRemoteAddressV4'), 'IPv4 CIDR matching is missing')
  assert(policy.includes('PolicyEngineShouldBlockRemoteAddressV6'), 'IPv6 CIDR matching is missing')
  assert(ale.includes('PolicyEngineShouldBlockRemoteAddressV4') && ale.includes('PolicyEngineShouldBlockRemoteAddressV6'),
    'ALE authorization does not enforce reputation prefixes')
  assert(manager.includes('InetPtonW') && manager.includes('blockedIpPrefixes'), 'native policy bridge does not parse CIDRs')
  assert(store.includes('blockedIpPrefixes') && store.includes('quicMode'), 'JSON policy does not project web protection to WFP')
  process.stdout.write('WFP web reputation contract passed.\n')
}

main()
