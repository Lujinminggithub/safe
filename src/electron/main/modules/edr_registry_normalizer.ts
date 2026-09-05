export type EdrRegistryView = 'native' | 'wow64_32'
export type EdrRegistryScope = 'machine' | 'user' | 'classes' | 'unknown'
export type EdrRegistryFamily =
  | 'service_driver'
  | 'run'
  | 'logon'
  | 'ifeo'
  | 'silent_process_exit'
  | 'appinit'
  | 'appcert'
  | 'active_setup'
  | 'authentication_package'
  | 'com_hijack'
  | 'protocol_hijack'
  | 'product'
  | 'other'

export interface NormalizedRegistryTarget {
  canonicalKey: string
  canonicalValue: string
  scope: EdrRegistryScope
  view: EdrRegistryView
  family: EdrRegistryFamily
  serviceName: string
  highRisk: boolean
}

function clean(value: string): string {
  return String(value || '').replace(/\0/g, '').replace(/\//g, '\\').replace(/\\+/g, '\\')
    .replace(/^\\+|\\+$/g, '').trim().toLowerCase()
}

function rootAlias(path: string, userSid: string): string {
  const aliases: Array<[RegExp, string]> = [
    [/^registry\\machine(?:\\|$)/, 'hklm\\'],
    [/^hkey_local_machine(?:\\|$)/, 'hklm\\'],
    [/^registry\\user(?:\\|$)/, 'hku\\'],
    [/^hkey_users(?:\\|$)/, 'hku\\'],
    [/^hkey_current_user(?:\\|$)/, `hku\\${clean(userSid) || 'unknown'}\\`],
    [/^hkcu(?:\\|$)/, `hku\\${clean(userSid) || 'unknown'}\\`],
    [/^hkey_classes_root(?:\\|$)/, 'hkcr\\'],
  ]
  let result = path
  for (const [pattern, replacement] of aliases) {
    if (pattern.test(result)) return result.replace(pattern, replacement)
  }
  return result
}

export function normalizeRegistryTarget(path: string, valueName = '', userSid = ''): NormalizedRegistryTarget {
  let canonicalKey = rootAlias(clean(path), userSid).replace(/\\+$/g, '')
  let view: EdrRegistryView = 'native'
  if (/(^|\\)wow6432node(?=\\|$)/.test(canonicalKey)) {
    view = 'wow64_32'
    canonicalKey = canonicalKey.replace(/(^|\\)wow6432node(?=\\|$)/g, '$1').replace(/\\+/g, '\\')
  }
  canonicalKey = canonicalKey.replace(/\\controlset\d{3}(?=\\|$)/g, '\\currentcontrolset')
  canonicalKey = canonicalKey.replace(/^hku\\([^\\]+)_classes(?=\\|$)/, 'hku\\$1\\software\\classes')
  const canonicalValue = clean(valueName)
  const scope: EdrRegistryScope = canonicalKey.startsWith('hklm\\') ? 'machine'
    : canonicalKey.startsWith('hku\\') ? 'user'
      : canonicalKey.startsWith('hkcr\\') ? 'classes' : 'unknown'

  let family: EdrRegistryFamily = 'other'
  let serviceName = ''
  const service = canonicalKey.match(/^hklm\\system\\currentcontrolset\\services\\([^\\]+)(?:\\|$)/)
  if (service?.[1].toLowerCase() === 'personalsafer') family = 'product'
  else if (service) {
    family = 'service_driver'
    serviceName = service[1]
  } else if (/\\software\\microsoft\\windows\\currentversion\\run(?:once)?$/.test(canonicalKey)) family = 'run'
  else if (/\\software\\microsoft\\windows nt\\currentversion\\winlogon(?:\\|$)/.test(canonicalKey)) family = 'logon'
  else if (/\\software\\microsoft\\windows nt\\currentversion\\image file execution options\\[^\\]+$/.test(canonicalKey)) family = 'ifeo'
  else if (/\\software\\microsoft\\windows nt\\currentversion\\silentprocessexit\\[^\\]+$/.test(canonicalKey)) family = 'silent_process_exit'
  else if (/\\software\\microsoft\\windows nt\\currentversion\\windows$/.test(canonicalKey) &&
    ['appinit_dlls', 'loadappinit_dlls', 'require_signed_appinit_dlls'].includes(canonicalValue)) family = 'appinit'
  else if (/^hklm\\system\\currentcontrolset\\control\\session manager\\appcertdlls$/.test(canonicalKey)) family = 'appcert'
  else if (/\\software\\microsoft\\active setup\\installed components\\[^\\]+$/.test(canonicalKey)) family = 'active_setup'
  else if (/^hklm\\system\\currentcontrolset\\control\\lsa$/.test(canonicalKey) &&
    ['authentication packages', 'security packages', 'notification packages'].includes(canonicalValue)) family = 'authentication_package'
  else if (/\\software\\classes\\clsid\\[^\\]+\\(?:inprocserver32|localserver32)$/.test(canonicalKey) ||
    /^hkcr\\clsid\\[^\\]+\\(?:inprocserver32|localserver32)$/.test(canonicalKey)) family = 'com_hijack'
  else if (/\\software\\classes\\[^\\]+\\shell\\open\\command$/.test(canonicalKey) ||
    /^hkcr\\[^\\]+\\shell\\open\\command$/.test(canonicalKey)) family = 'protocol_hijack'

  return {
    canonicalKey,
    canonicalValue,
    scope,
    view,
    family,
    serviceName,
    highRisk: !['other', 'run'].includes(family),
  }
}
