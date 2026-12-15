import type { ImPlatformAdapter, ImPlatformErrorCode } from '../application/ports'
import type { ImPlatform } from '../domain/types'

export function createUnsupportedImTextAdapter(platform: ImPlatform,
    errorCode: Extract<ImPlatformErrorCode, 'IM_PLATFORM_UNSUPPORTED' | 'IM_PLATFORM_CAPABILITY_MISSING'>): ImPlatformAdapter {
  return {
    platform,
    discovery: { subscribe: () => () => {} },
    editors: {
      probe: () => ({ state: 'unsupported', errorCode }),
      snapshot: () => ({ state: 'unsupported', errorCode }),
      watch: () => null,
      unwatch: () => false,
    },
    interception: {
      install: () => ({ success: false, errorCode }),
      update: () => false,
      remove: () => ({ success: false, errorCode }),
    },
    verdicts: {
      open: () => ({ success: false, errorCode }),
      publish: () => false,
      remove: () => false,
      close: () => {},
    },
    health: () => ({ state: 'unsupported', errorCode }),
  }
}
