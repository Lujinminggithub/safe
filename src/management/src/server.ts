import { readFile } from 'node:fs/promises'
import { fileURLToPath } from 'node:url'
import Fastify from 'fastify'
import { AdminAuthService } from './auth/admin_auth_service.ts'
import { ClientReleaseStore } from './client_release/client_release_store.ts'
import { SimplePackageService } from './client_release/simple_package_service.ts'
import { ensureBootstrapAdmin } from './auth/bootstrap_admin.ts'
import { AgentIdentityResolver } from './agent_identity.ts'
import { assembleManagementApp } from './app.ts'
import { loadConfig } from './config.ts'
import { createDatabasePool, runMigrations } from './database.ts'
import { deriveEnrollmentTokenHmacKey } from './enrollment/enrollment_token_key.ts'
import { PersistentCertificateAuthority } from './pki/certificate_authority.ts'
import { EnrollmentService } from './pki/enrollment.ts'
import type { EdrRulePack } from './policy/policy_compiler.ts'
import { PolicyService } from './policy/policy_service.ts'
import { PolicySigner } from './policy/policy_signer.ts'
import { InMemoryNotificationBus, RedisNotificationBus, type NotificationBus } from './redis.ts'
import { DeviceRepository } from './repositories/device_repository.ts'
import { PolicyRepository } from './repositories/policy_repository.ts'
import { TaskRepository } from './repositories/task_repository.ts'
import { TaskSigner } from './task/task_signer.ts'
import { UninstallAuthorizationService } from './uninstall/uninstall_authorization_service.ts'
import { deriveUninstallCodeHmacKey } from './uninstall/uninstall_code_key.ts'
import { UninstallTicketSigner } from './uninstall/uninstall_ticket_signer.ts'
import { registerManagementWeb } from './web_assets.ts'
import { DeploymentAuditOutboxConsumer } from './audit/deployment_audit_outbox.ts'

async function main(): Promise<void> {
  const config = loadConfig()
  const [tlsCertificate, tlsPrivateKey, caCertificatePem, caPrivateKeyPem, policyKeyPem, taskKeyPem,
    uninstallKeyPem, rulePackRaw] =
    await Promise.all([
      readFile(config.tlsCertificatePath),
      readFile(config.tlsPrivateKeyPath),
      readFile(config.caCertificatePath, 'utf8'),
      readFile(config.caPrivateKeyPath, 'utf8'),
      readFile(config.policySigningKeyPath, 'utf8'),
      readFile(config.taskSigningKeyPath, 'utf8'),
      readFile(config.uninstallSigningKeyPath, 'utf8'),
      readFile(config.edrRulePackPath, 'utf8'),
    ])
  const pool = createDatabasePool(config.databaseUrl)
  await runMigrations(pool, config.migrationDirectoryPath)
  await ensureBootstrapAdmin(pool)
  const certificateAuthority = await PersistentCertificateAuthority.create({
    certificatePem: caCertificatePem,
    privateKeyPkcs8Pem: caPrivateKeyPem,
  })
  const policySigner = PolicySigner.fromPrivateKeyPem('policy-key-1', policyKeyPem)
  const taskSigner = TaskSigner.fromPrivateKeyPem('task-key-1', taskKeyPem)
  const uninstallSigner = UninstallTicketSigner.fromPrivateKeyPem('uninstall-key-1', uninstallKeyPem)
  let rulePack: EdrRulePack
  try {
    rulePack = JSON.parse(rulePackRaw) as EdrRulePack
  } catch {
    throw new Error('EDR_RULE_PACK_INVALID')
  }
  let notificationBus: NotificationBus = new InMemoryNotificationBus()
  let redisState: 'ready' | 'degraded' | 'disabled' = config.redisUrl ? 'degraded' : 'disabled'
  if (config.redisUrl) {
    try {
      notificationBus = await RedisNotificationBus.connect(config.redisUrl)
      redisState = 'ready'
    } catch {
      redisState = 'degraded'
    }
  }

  const auth = await AdminAuthService.create({ pool, masterKey: config.masterKey, secureCookies: true })
  const clientReleaseStore = new ClientReleaseStore(config.clientReleaseStoragePath)
  await clientReleaseStore.initialize()
  await clientReleaseStore.cleanupTemporary(config.clientReleaseTempTtlMs)
  const enrollmentTokenHmacKey = deriveEnrollmentTokenHmacKey(config.masterKey, config.tenantId)
  const clientPackages = new SimplePackageService(pool, clientReleaseStore, {
    tenantId: config.tenantId, managementUrl: config.managementUrl,
    trustAnchorSha256: certificateAuthority.caFingerprintSha256,
    maxExecutableBytes: 1024 * 1024 * 1024, maxArchiveBytes: 1100 * 1024 * 1024,
    signingKeys: [
      { usage: 'policy', algorithm: 'ed25519', keyId: policySigner.keyId, publicKeyPem: policySigner.publicKeyPem },
      { usage: 'task', algorithm: 'ed25519', keyId: taskSigner.keyId, publicKeyPem: taskSigner.publicKeyPem },
      { usage: 'uninstall', algorithm: 'ed25519', keyId: uninstallSigner.keyId,
        publicKeyPem: uninstallSigner.publicKeyPem },
    ],
  })
  const devices = new DeviceRepository(pool)
  const tasks = new TaskRepository(pool)
  const identity = new AgentIdentityResolver(pool)
  const managementWebsocketUrl = config.managementUrl.replace(/^https:/u, 'wss:') + '/api/v1/agent/control'
  const policies = new PolicyService(new PolicyRepository(pool), policySigner, {
    tenantId: config.tenantId,
    minimumAgentVersion: config.minimumAgentVersion,
    rulePack,
    management: {
      endpoints: [{ id: 'primary', httpsUrl: config.managementUrl, websocketUrl: managementWebsocketUrl, priority: 1 }],
      tls: { minimumVersion: '1.2', requireMutualTls: true, trustAnchorIds: ['device-ca-1'] },
      connection: { heartbeatSeconds: 30, pollIntervalSeconds: 300, requestTimeoutMs: 15_000, maxBackoffSeconds: 300 },
      bypass: { addresses: [], ports: [] },
    },
  })
  const app = Fastify({
    logger: true,
    bodyLimit: 1024 * 1024,
    https: {
      cert: tlsCertificate,
      key: tlsPrivateKey,
      ca: caCertificatePem,
      requestCert: true,
      rejectUnauthorized: false,
      minVersion: 'TLSv1.2',
    },
  })
  const deploymentAuditOutbox = new DeploymentAuditOutboxConsumer(pool, {
    onDegraded: (health) => app.log.warn({ auditOutbox: health }, 'deployment audit outbox degraded'),
  })
  await assembleManagementApp(app, {
    pool,
    auth,
    enrollment: new EnrollmentService(pool, certificateAuthority, enrollmentTokenHmacKey,
      { tenantId: config.tenantId }),
    enrollmentBootstrap: {
      managementUrl: config.managementUrl,
      tenantId: config.tenantId,
      trustAnchorSha256: certificateAuthority.caFingerprintSha256,
      signingKeys: [
        { usage: 'policy', algorithm: 'ed25519', keyId: policySigner.keyId, publicKeyPem: policySigner.publicKeyPem },
        { usage: 'task', algorithm: 'ed25519', keyId: taskSigner.keyId, publicKeyPem: taskSigner.publicKeyPem },
        { usage: 'uninstall', algorithm: 'ed25519', keyId: uninstallSigner.keyId,
          publicKeyPem: uninstallSigner.publicKeyPem },
      ],
    },
    clientPackages: { service: clientPackages, store: clientReleaseStore,
      options: { maxFileBytes: 1024 * 1024 * 1024, maxTotalBytes: 1024 * 1024 * 1024 } },
    policies,
    devices,
    tasks,
    taskSigner,
    uninstallAuthorizations: new UninstallAuthorizationService({
      pool,
      tenantId: config.tenantId,
      codeHmacKey: deriveUninstallCodeHmacKey(config.masterKey, config.tenantId),
      ticketSigner: uninstallSigner,
    }),
    notifications: notificationBus,
    resolveDeviceId: (request) => identity.resolve(request),
    readiness: {
      database: async () => { await pool.query('select 1') },
      signingReady: () => Boolean(policySigner.publicKeyPem && taskSigner.publicKeyPem && uninstallSigner.publicKeyPem),
      redisState: () => redisState,
      auditOutboxState: () => deploymentAuditOutbox.health(),
      releaseStorage: () => clientReleaseStore.assertCapacity(1100 * 1024 * 1024 + 1024 * 1024 * 1024),
    },
    tenantId: config.tenantId,
  })
  await registerManagementWeb(app, fileURLToPath(new URL('../web', import.meta.url)))
  deploymentAuditOutbox.start()
  const releaseCleanupTimer = setInterval(() => {
    void clientReleaseStore.cleanupTemporary(config.clientReleaseTempTtlMs)
      .catch((error) => app.log.warn({ error }, 'client release temporary cleanup failed'))
  }, 60 * 60 * 1000)
  releaseCleanupTimer.unref()

  let shuttingDown = false
  const shutdown = async (): Promise<void> => {
    if (shuttingDown) return
    shuttingDown = true
    deploymentAuditOutbox.stop()
    clearInterval(releaseCleanupTimer)
    await app.close()
    await notificationBus.close()
    await pool.end()
  }
  process.once('SIGTERM', () => { void shutdown() })
  process.once('SIGINT', () => { void shutdown() })
  await app.listen({ host: config.host, port: config.port })
}

void main().catch((error: unknown) => {
  const code = error instanceof Error && /^[A-Z][A-Z0-9_]+$/u.test(error.message) ? error.message : 'MANAGEMENT_START_FAILED'
  process.stderr.write(`${code}\n`)
  process.exitCode = 1
})
