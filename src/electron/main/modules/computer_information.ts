import { statfsSync } from 'node:fs'
import { hostname, networkInterfaces, release, type as osType, uptime, totalmem, freemem } from 'node:os'

export interface NetworkCounterSample {
  name: string
  received: number
  sent: number
}

export interface NetworkRate {
  name: string
  inBytesPerSec: number
  outBytesPerSec: number
}

interface PreviousNetworkCounter extends NetworkCounterSample { atMs: number }

export interface NetworkAdapterIdentity { name: string; mac: string; internal: boolean }

export function readNetworkAdapterIdentities(): NetworkAdapterIdentity[] {
  return Object.entries(networkInterfaces()).flatMap(([name, addresses]) => (addresses ?? []).map((address) => ({
    name,
    mac: address.mac,
    internal: address.internal,
  })))
}

export class NetworkRateSampler {
  private readonly previous = new Map<string, PreviousNetworkCounter>()

  push(samples: NetworkCounterSample[], atMs = Date.now()): NetworkRate[] {
    if (!Number.isFinite(atMs) || atMs < 0) throw new Error('NETWORK_SAMPLE_TIME_INVALID')
    return samples.slice(0, 128).map((sample) => {
      const name = typeof sample.name === 'string' ? sample.name.trim().slice(0, 256) : ''
      if (!name || !Number.isFinite(sample.received) || !Number.isFinite(sample.sent) ||
          sample.received < 0 || sample.sent < 0) throw new Error('NETWORK_SAMPLE_INVALID')
      const key = name.toLocaleLowerCase('en-US')
      const previous = this.previous.get(key)
      this.previous.set(key, { name, received: sample.received, sent: sample.sent, atMs })
      if (!previous || atMs <= previous.atMs || sample.received < previous.received || sample.sent < previous.sent) {
        return { name, inBytesPerSec: 0, outBytesPerSec: 0 }
      }
      const elapsedSeconds = (atMs - previous.atMs) / 1000
      return {
        name,
        inBytesPerSec: Math.max(0, Math.round((sample.received - previous.received) / elapsedSeconds)),
        outBytesPerSec: Math.max(0, Math.round((sample.sent - previous.sent) / elapsedSeconds)),
      }
    })
  }
}

export interface ComputerInformationView {
  deviceName: string
  windowsVersion: string
  agentVersion: string
  cpuPercent: number
  memory: { usedBytes: number; totalBytes: number }
  disks: Array<{ name: string; freeBytes: number; totalBytes: number }>
  network: Array<{ name: string; addresses: string[]; inBytesPerSec: number; outBytesPerSec: number }>
  uptimeSeconds: number
  managementConnected: boolean
  lastSyncAt: string | null
}

function boundedText(value: unknown, maximum: number): string {
  if (typeof value !== 'string') throw new Error('COMPUTER_INFO_INVALID')
  const cleaned = value.replace(/[\u0000-\u001f\u007f-\u009f]/gu, ' ').trim()
  if (!cleaned || cleaned.length > maximum) throw new Error('COMPUTER_INFO_INVALID')
  return cleaned
}

function boundedNumber(value: unknown, maximum = Number.MAX_SAFE_INTEGER): number {
  if (typeof value !== 'number' || !Number.isFinite(value) || value < 0 || value > maximum) {
    throw new Error('COMPUTER_INFO_INVALID')
  }
  return value
}

export function createComputerInformationView(input: Partial<ComputerInformationView>): ComputerInformationView {
  const memory = input.memory
  if (!memory || typeof memory !== 'object') throw new Error('COMPUTER_INFO_INVALID')
  const disks = Array.isArray(input.disks) ? input.disks.slice(0, 64).map((disk) => ({
    name: boundedText(disk.name, 64),
    freeBytes: boundedNumber(disk.freeBytes),
    totalBytes: boundedNumber(disk.totalBytes),
  })) : (() => { throw new Error('COMPUTER_INFO_INVALID') })()
  const network = Array.isArray(input.network) ? input.network.slice(0, 128).map((item) => ({
    name: boundedText(item.name, 256),
    addresses: Array.isArray(item.addresses)
      ? item.addresses.slice(0, 32).map((address) => boundedText(address, 128))
      : (() => { throw new Error('COMPUTER_INFO_INVALID') })(),
    inBytesPerSec: boundedNumber(item.inBytesPerSec),
    outBytesPerSec: boundedNumber(item.outBytesPerSec),
  })) : (() => { throw new Error('COMPUTER_INFO_INVALID') })()
  const lastSyncAt = input.lastSyncAt === undefined || input.lastSyncAt === null
    ? null
    : Number.isFinite(Date.parse(input.lastSyncAt)) ? new Date(input.lastSyncAt).toISOString()
      : (() => { throw new Error('COMPUTER_INFO_INVALID') })()
  return {
    deviceName: boundedText(input.deviceName, 255),
    windowsVersion: boundedText(input.windowsVersion, 255),
    agentVersion: boundedText(input.agentVersion, 64),
    cpuPercent: boundedNumber(input.cpuPercent, 100),
    memory: { usedBytes: boundedNumber(memory.usedBytes), totalBytes: boundedNumber(memory.totalBytes) },
    disks,
    network,
    uptimeSeconds: boundedNumber(input.uptimeSeconds),
    managementConnected: input.managementConnected === true,
    lastSyncAt,
  }
}

export interface ComputerInformationSources {
  agentVersion: string
  cpuPercent: number
  networkCounters: NetworkCounterSample[]
  managementConnected: boolean
  lastSyncAt: string | null
  systemDrive?: string
}

export function readComputerInformation(
  sources: ComputerInformationSources,
  sampler: NetworkRateSampler,
): ComputerInformationView {
  const totalBytes = totalmem()
  const interfaces = networkInterfaces()
  const rates = sampler.push(sources.networkCounters)
  const rateByName = new Map(rates.map((rate) => [rate.name.toLocaleLowerCase('en-US'), rate]))
  const network = Object.entries(interfaces).map(([name, addresses]) => {
    const rate = rateByName.get(name.toLocaleLowerCase('en-US'))
    return {
      name,
      addresses: (addresses || []).filter((address) => !address.internal).map((address) => address.address),
      inBytesPerSec: rate?.inBytesPerSec || 0,
      outBytesPerSec: rate?.outBytesPerSec || 0,
    }
  })
  const drive = sources.systemDrive || process.env.SystemDrive || 'C:'
  let disks: ComputerInformationView['disks'] = []
  try {
    const stats = statfsSync(`${drive}\\`, { bigint: true })
    const blockSize = stats.bsize
    disks = [{ name: drive, freeBytes: Number(stats.bavail * blockSize), totalBytes: Number(stats.blocks * blockSize) }]
  } catch {}
  return createComputerInformationView({
    deviceName: hostname(),
    windowsVersion: `${osType()} ${release()}`,
    agentVersion: sources.agentVersion,
    cpuPercent: sources.cpuPercent,
    memory: { usedBytes: totalBytes - freemem(), totalBytes },
    disks,
    network,
    uptimeSeconds: Math.floor(uptime()),
    managementConnected: sources.managementConnected,
    lastSyncAt: sources.lastSyncAt,
  })
}
