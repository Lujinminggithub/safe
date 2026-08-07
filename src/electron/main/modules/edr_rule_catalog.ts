import type { EdrCapabilityId, EdrResponse, EdrResponseAction, EdrRuleFailureMode, EdrRuleMode, EdrSeverity } from './edr_types'

export interface EdrRuleDefinition {
  id: string
  name: string
  version: number
  stage: 'P0' | 'P1'
  severity: EdrSeverity
  execution: 'kernel_inline' | 'broker_correlated'
  blockSupported: boolean
  defaultMode: EdrRuleMode
  defaultResponse: EdrResponse
  defaultFailureMode: EdrRuleFailureMode
  requiredCapabilities: EdrCapabilityId[]
  authorizedActions: EdrResponseAction[]
  attackTechniques: string[]
  requiredEvidence: string[]
}

const p0 = (value: Omit<EdrRuleDefinition, 'stage' | 'version'>): EdrRuleDefinition => ({ ...value, stage: 'P0', version: 1 })
const p1 = (value: Omit<EdrRuleDefinition, 'stage' | 'version' | 'blockSupported' | 'defaultMode' | 'defaultResponse' | 'defaultFailureMode'>): EdrRuleDefinition => ({
  ...value,
  stage: 'P1',
  version: 1,
  blockSupported: false,
  defaultMode: 'audit',
  defaultResponse: 'alert',
  defaultFailureMode: 'audit',
})

export const EDR_RULE_CATALOG: readonly EdrRuleDefinition[] = [
  p0({ id: 'EDR-PROC-001', name: 'Suspicious user-writable execution', severity: 'high', execution: 'broker_correlated', blockSupported: false, defaultMode: 'audit', defaultResponse: 'alert', defaultFailureMode: 'audit', requiredCapabilities: ['process_snapshot'], authorizedActions: ['quarantine_file'], attackTechniques: ['T1204', 'T1105'], requiredEvidence: ['actor', 'image_path', 'signature', 'parent_chain'] }),
  p0({ id: 'EDR-PROC-002', name: 'Office browser or IM child abuse', severity: 'high', execution: 'broker_correlated', blockSupported: false, defaultMode: 'audit', defaultResponse: 'alert', defaultFailureMode: 'audit', requiredCapabilities: ['process_snapshot'], authorizedActions: ['suspend_process_tree'], attackTechniques: ['T1059', 'T1218'], requiredEvidence: ['actor', 'parent_chain', 'command_predicate'] }),
  p0({ id: 'EDR-PROC-003', name: 'Encoded or download script chain', severity: 'critical', execution: 'broker_correlated', blockSupported: false, defaultMode: 'audit', defaultResponse: 'alert', defaultFailureMode: 'audit', requiredCapabilities: ['process_snapshot', 'command_line_sensor', 'network_sensor'], authorizedActions: ['suspend_process_tree', 'isolate_network'], attackTechniques: ['T1059.001', 'T1105'], requiredEvidence: ['actor', 'command_tokens', 'network_effect'] }),
  p0({ id: 'EDR-MEM-001', name: 'Cross-process injection rights', severity: 'high', execution: 'kernel_inline', blockSupported: false, defaultMode: 'audit', defaultResponse: 'alert', defaultFailureMode: 'audit', requiredCapabilities: ['process_handle_sensor'], authorizedActions: ['suspend_process_tree'], attackTechniques: ['T1055'], requiredEvidence: ['actor', 'target_process', 'requested_access'] }),
  p0({ id: 'EDR-CRED-001', name: 'Credential process access', severity: 'critical', execution: 'kernel_inline', blockSupported: true, defaultMode: 'block', defaultResponse: 'block_operation', defaultFailureMode: 'fail_closed', requiredCapabilities: ['process_handle_sensor'], authorizedActions: ['suspend_process_tree', 'isolate_network'], attackTechniques: ['T1003.001'], requiredEvidence: ['actor', 'target_process', 'requested_access', 'kernel_decision'] }),
  p0({ id: 'EDR-CRED-002', name: 'Credential hive or shadow-copy access', severity: 'critical', execution: 'kernel_inline', blockSupported: true, defaultMode: 'block', defaultResponse: 'block_operation', defaultFailureMode: 'fail_closed', requiredCapabilities: ['registry_sensor', 'file_sensor'], authorizedActions: ['suspend_process_tree', 'quarantine_file'], attackTechniques: ['T1003.002', 'T1003.004'], requiredEvidence: ['actor', 'normalized_target', 'operation', 'kernel_decision'] }),
  p0({ id: 'EDR-PERSIST-001', name: 'Service or driver persistence', severity: 'critical', execution: 'kernel_inline', blockSupported: true, defaultMode: 'block', defaultResponse: 'block_operation', defaultFailureMode: 'fail_closed', requiredCapabilities: ['registry_sensor', 'image_load_sensor'], authorizedActions: ['rollback_persistence', 'quarantine_file'], attackTechniques: ['T1543.003', 'T1547.006'], requiredEvidence: ['actor', 'service_target', 'image_identity', 'installer_transaction'] }),
  p0({ id: 'EDR-PERSIST-002', name: 'High-risk logon persistence', severity: 'high', execution: 'kernel_inline', blockSupported: true, defaultMode: 'block', defaultResponse: 'block_operation', defaultFailureMode: 'fail_closed', requiredCapabilities: ['registry_sensor'], authorizedActions: ['rollback_persistence', 'quarantine_file'], attackTechniques: ['T1547.001', 'T1546.012'], requiredEvidence: ['actor', 'registry_family', 'payload_identity', 'kernel_decision'] }),
  p0({ id: 'EDR-PERSIST-003', name: 'COM or protocol hijack', severity: 'high', execution: 'kernel_inline', blockSupported: true, defaultMode: 'block', defaultResponse: 'block_operation', defaultFailureMode: 'fail_closed', requiredCapabilities: ['registry_sensor', 'image_load_sensor'], authorizedActions: ['rollback_persistence', 'quarantine_file'], attackTechniques: ['T1546.015'], requiredEvidence: ['actor', 'registration_target', 'payload_identity', 'ownership'] }),
  p0({ id: 'EDR-DEF-001', name: 'Security control tampering', severity: 'critical', execution: 'kernel_inline', blockSupported: true, defaultMode: 'block', defaultResponse: 'block_operation', defaultFailureMode: 'fail_closed', requiredCapabilities: ['registry_sensor'], authorizedActions: [], attackTechniques: ['T1562.001', 'T1562.004'], requiredEvidence: ['actor', 'protected_target', 'maintenance_challenge', 'kernel_decision'] }),
  p0({ id: 'EDR-RANSOM-001', name: 'Destructive file mutation burst', severity: 'critical', execution: 'broker_correlated', blockSupported: true, defaultMode: 'audit', defaultResponse: 'alert', defaultFailureMode: 'audit', requiredCapabilities: ['file_sensor'], authorizedActions: ['suspend_process_tree', 'terminate_process_tree', 'quarantine_file', 'isolate_network'], attackTechniques: ['T1486'], requiredEvidence: ['actor', 'distinct_files', 'directory_span', 'replacement_pattern'] }),
  p0({ id: 'EDR-RANSOM-002', name: 'Recovery inhibition', severity: 'critical', execution: 'kernel_inline', blockSupported: true, defaultMode: 'block', defaultResponse: 'block_operation', defaultFailureMode: 'fail_closed', requiredCapabilities: ['process_snapshot', 'registry_sensor'], authorizedActions: ['suspend_process_tree'], attackTechniques: ['T1490'], requiredEvidence: ['actor', 'recovery_target', 'operation', 'kernel_decision'] }),
  p0({ id: 'EDR-DRV-001', name: 'Untrusted or vulnerable driver load', severity: 'critical', execution: 'kernel_inline', blockSupported: true, defaultMode: 'block', defaultResponse: 'block_operation', defaultFailureMode: 'fail_closed', requiredCapabilities: ['image_load_sensor'], authorizedActions: ['quarantine_file'], attackTechniques: ['T1068', 'T1547.006'], requiredEvidence: ['actor', 'driver_identity', 'catalog_state', 'vulnerable_hash'] }),

  p1({ id: 'EDR-TASK-001', name: 'Scheduled task persistence', severity: 'high', execution: 'broker_correlated', requiredCapabilities: ['scheduled_task_sensor'], authorizedActions: ['rollback_persistence'], attackTechniques: ['T1053.005'], requiredEvidence: ['actor', 'task_action', 'principal', 'trigger'] }),
  p1({ id: 'EDR-WMI-001', name: 'WMI permanent event subscription', severity: 'high', execution: 'broker_correlated', requiredCapabilities: ['wmi_sensor'], authorizedActions: ['rollback_persistence'], attackTechniques: ['T1546.003'], requiredEvidence: ['actor', 'filter', 'consumer', 'binding'] }),
  p1({ id: 'EDR-MODULE-001', name: 'DLL side-loading or search-order abuse', severity: 'high', execution: 'broker_correlated', requiredCapabilities: ['image_load_sensor'], authorizedActions: ['quarantine_file'], attackTechniques: ['T1574.001', 'T1574.002'], requiredEvidence: ['host_identity', 'module_identity', 'load_path'] }),
  p1({ id: 'EDR-SCRIPT-001', name: 'Script and macro content', severity: 'high', execution: 'broker_correlated', requiredCapabilities: ['amsi_sensor', 'process_snapshot'], authorizedActions: ['suspend_process_tree'], attackTechniques: ['T1059', 'T1204.002'], requiredEvidence: ['actor', 'content_metadata', 'document_origin', 'child_effect'] }),
  p1({ id: 'EDR-CRED-003', name: 'Browser or DPAPI credential access', severity: 'high', execution: 'broker_correlated', requiredCapabilities: ['file_sensor', 'process_handle_sensor'], authorizedActions: ['suspend_process_tree'], attackTechniques: ['T1555.003', 'T1555.004'], requiredEvidence: ['actor', 'credential_store', 'access_mode'] }),
  p1({ id: 'EDR-ACCOUNT-001', name: 'Security account or group change', severity: 'high', execution: 'broker_correlated', requiredCapabilities: ['account_sensor'], authorizedActions: ['rollback_persistence'], attackTechniques: ['T1098', 'T1136.001'], requiredEvidence: ['actor', 'account', 'group', 'change'] }),
  p1({ id: 'EDR-LATERAL-001', name: 'Remote execution or lateral movement', severity: 'critical', execution: 'broker_correlated', requiredCapabilities: ['network_sensor', 'process_snapshot'], authorizedActions: ['isolate_network'], attackTechniques: ['T1021', 'T1569.002'], requiredEvidence: ['actor_tree', 'remote_host', 'execution_channel', 'sequence'] }),
  p1({ id: 'EDR-EXFIL-001', name: 'Archive and exfiltration sequence', severity: 'high', execution: 'broker_correlated', requiredCapabilities: ['file_sensor', 'network_sensor'], authorizedActions: ['isolate_network'], attackTechniques: ['T1560', 'T1041'], requiredEvidence: ['sensitive_reads', 'archive', 'external_flow', 'actor_tree'] }),
  p1({ id: 'EDR-C2-001', name: 'Command-and-control behavior', severity: 'high', execution: 'broker_correlated', requiredCapabilities: ['network_sensor', 'process_snapshot'], authorizedActions: ['isolate_network'], attackTechniques: ['T1071', 'T1095'], requiredEvidence: ['actor', 'destination_profile', 'periodicity', 'network_fallback'] }),
  p1({ id: 'EDR-BASELINE-001', name: 'Persistence inventory drift', severity: 'medium', execution: 'broker_correlated', requiredCapabilities: ['local_persistence_sensors'], authorizedActions: ['rollback_persistence'], attackTechniques: ['T1547', 'T1562.004'], requiredEvidence: ['signed_baseline', 'inventory_delta', 'actor'] }),
  p1({ id: 'EDR-DISCOVERY-001', name: 'Mass discovery and collection', severity: 'high', execution: 'broker_correlated', requiredCapabilities: ['file_sensor', 'process_snapshot'], authorizedActions: ['suspend_process_tree'], attackTechniques: ['T1087', 'T1083', 'T1119'], requiredEvidence: ['actor_tree', 'target_families', 'read_rate', 'follow_on_effect'] }),
]

export const EDR_RULE_BY_ID = new Map(EDR_RULE_CATALOG.map((rule) => [rule.id, rule]))
