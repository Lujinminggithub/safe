import { defineStore } from 'pinia'

import { api, ApiError, uploadForm } from '@/api/client'

export interface PackageRelease {
  id: string
  version: string
  executableName: string
  executableSha256: string
  executableSize: number
  zipName: string
  zipSha256: string
  zipSize: number
  createdBy: string
  createdAt: string
  current: boolean
}

const messages: Record<string, string> = {
  CLIENT_PACKAGE_FILENAME_INVALID: '安装程序文件名必须为 PersonalSafer Setup <版本号>.exe。',
  CLIENT_PACKAGE_UPLOAD_PARTS_INVALID: '请选择一个 PersonalSafer 安装程序 EXE。',
  CLIENT_PACKAGE_UPLOAD_INVALID: '安装程序上传不完整，请重新选择后上传。',
  CLIENT_PACKAGE_UPLOAD_TOO_LARGE: '安装程序超过服务器允许的大小。',
  CLIENT_PACKAGE_DUPLICATE: '该版本或相同内容的安装程序已经发布。',
  CLIENT_PACKAGE_NOT_FOUND: '选择的历史版本不存在或已超出三版本保留范围。',
  CLIENT_RELEASE_STORAGE_LOW: '服务器发布存储空间不足，请联系系统管理员。',
}

function friendly(error: unknown, fallback: string): string {
  if (error instanceof ApiError && error.status === 401) return '登录状态已失效，请重新登录。'
  return error instanceof ApiError ? (messages[error.code] ?? fallback) : fallback
}

export const LATEST_PACKAGE_URL = '/downloads/PersonalSafer-latest.zip'

export const useClientReleasesStore = defineStore('client-releases', {
  state: () => ({
    releases: [] as PackageRelease[],
    current: null as PackageRelease | null,
    loading: false,
    uploading: false,
    uploadProgress: 0,
    operationBusy: false,
    busyId: '',
    error: '',
  }),
  actions: {
    async load() {
      this.loading = true
      this.error = ''
      try { await this.refreshWithoutBusyReset() }
      catch (error) { this.error = friendly(error, '暂时无法读取客户端发布信息，请稍后重试。') }
      finally { this.loading = false }
    },

    async upload(installer: File) {
      if (this.operationBusy) return
      this.operationBusy = true
      this.uploading = true
      this.uploadProgress = 0
      this.error = ''
      const body = new FormData()
      body.append('installer', installer)
      try {
        await api('/api/v1/auth/me')
        await uploadForm<PackageRelease>('/api/v1/client-package-releases', body,
          (progress) => { this.uploadProgress = progress })
        await this.refreshWithoutBusyReset()
      } catch (error) {
        this.error = friendly(error, '客户端安装程序上传失败，请检查文件后重试。')
      } finally {
        this.uploading = false
        this.operationBusy = false
      }
    },

    async activate(release: PackageRelease) {
      if (release.current || this.operationBusy) return
      this.operationBusy = true
      this.busyId = release.id
      this.error = ''
      try {
        await api<PackageRelease>(`/api/v1/client-package-releases/${release.id}/activate`, { method: 'POST' })
        await this.refreshWithoutBusyReset()
      } catch (error) {
        this.error = friendly(error, '切换当前客户端版本失败，请稍后重试。')
      } finally {
        this.busyId = ''
        this.operationBusy = false
      }
    },

    clearError() { this.error = '' },

    async refreshWithoutBusyReset() {
      const [history, current] = await Promise.all([
        api<{ releases: PackageRelease[] }>('/api/v1/client-package-releases'),
        api<{ release: PackageRelease | null }>('/api/v1/client-package-current'),
      ])
      this.releases = (history.releases ?? []).slice(0, 3)
      this.current = current.release ?? null
    },
  },
})
