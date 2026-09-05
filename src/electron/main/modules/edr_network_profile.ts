import { isIP } from 'node:net'

export interface EdrNetworkTarget {
  address: string
  port: number
  isIp: boolean
  external: boolean
  privateNetwork: boolean
}

function privateIpv4(address: string): boolean {
  const octets = address.split('.').map(Number)
  if (octets.length !== 4 || octets.some((value) => !Number.isInteger(value) || value < 0 || value > 255)) return false
  return octets[0] === 10 || octets[0] === 127 || octets[0] === 0 ||
    (octets[0] === 169 && octets[1] === 254) ||
    (octets[0] === 172 && octets[1] >= 16 && octets[1] <= 31) ||
    (octets[0] === 192 && octets[1] === 168)
}

function privateIpv6(address: string): boolean {
  const value = address.toLowerCase()
  return value === '::1' || value === '::' || value.startsWith('fe8') || value.startsWith('fe9') ||
    value.startsWith('fea') || value.startsWith('feb') || value.startsWith('fc') || value.startsWith('fd')
}

export function profileNetworkTarget(target: string, remoteAddress = '', remotePort = 0): EdrNetworkTarget {
  let address = String(remoteAddress || '').trim().toLowerCase()
  let port = Number(remotePort) || 0
  if (!address) {
    const value = String(target || '').trim()
    const bracketed = /^\[([^\]]+)](?::(\d+))?$/.exec(value)
    const hostPort = /^([^:]+):(\d+)$/.exec(value)
    if (bracketed) {
      address = bracketed[1].toLowerCase()
      port = port || Number(bracketed[2] || 0)
    } else if (hostPort) {
      address = hostPort[1].toLowerCase()
      port = port || Number(hostPort[2])
    } else {
      address = value.toLowerCase()
    }
  }
  const version = isIP(address)
  const internalHostname = version === 0 && (address === 'localhost' || !address.includes('.') ||
    /\.(?:local|internal|lan|home|corp)$/.test(address))
  const privateNetwork = version === 4 ? privateIpv4(address) : version === 6 ? privateIpv6(address) : internalHostname
  // Unresolved host names are not enough evidence of an Internet destination. The transport normally supplies a
  // resolved remoteAddress; callers must wait for that observation before classifying an FQDN as external.
  const external = version > 0 && Boolean(address) && !privateNetwork
  return { address: address.slice(0, 512), port, isIp: version > 0, privateNetwork, external }
}
