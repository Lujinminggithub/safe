export const EDR_CAPABILITY_IDS = [
  'process_snapshot', 'file_sensor', 'network_sensor', 'process_handle_sensor', 'image_load_sensor',
  'registry_sensor', 'scheduled_task_sensor', 'wmi_sensor', 'account_sensor', 'amsi_sensor',
  'command_line_sensor', 'local_persistence_sensors', 'signed_persistence_baseline', 'event_transport',
  'event_reorder_buffer', 'event_store', 'finding_store', 'policy_store', 'incident_store',
  'process_response', 'file_quarantine', 'network_isolation', 'persistence_recovery', 'response_store',
] as const

export type EdrCapabilityId = typeof EDR_CAPABILITY_IDS[number]
