create table if not exists admin_users (
  id text primary key,
  username text not null unique,
  password_hash text not null,
  totp_secret_ciphertext text,
  role text not null check (role in ('system_admin', 'policy_admin', 'auditor')),
  status text not null default 'active' check (status in ('active', 'locked', 'disabled')),
  failed_login_count integer not null default 0 check (failed_login_count >= 0),
  locked_until timestamptz,
  last_login_at timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table if not exists admin_sessions (
  id text primary key,
  user_id text not null references admin_users(id) on delete cascade,
  token_hash text not null unique,
  csrf_hash text not null,
  ip_address text,
  user_agent text,
  expires_at timestamptz not null,
  created_at timestamptz not null default now(),
  last_seen_at timestamptz not null default now()
);

create table if not exists devices (
  id text primary key,
  name text not null,
  agent_version text not null,
  operating_system text,
  state text not null check (state in ('protected', 'protected_offline', 'attention', 'repair_required', 'maintenance')),
  policy_generation bigint not null default 0 check (policy_generation >= 0),
  certificate_serial text,
  last_seen_at timestamptz not null,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table if not exists device_certificates (
  id text primary key,
  device_id text not null references devices(id) on delete cascade,
  serial_number text not null unique,
  fingerprint_sha256 text not null unique,
  certificate_pem text not null,
  issued_at timestamptz not null,
  expires_at timestamptz not null,
  revoked_at timestamptz,
  replaced_by_id text references device_certificates(id),
  created_at timestamptz not null default now()
);

create table if not exists enrollment_tokens (
  id text primary key,
  token_hash text not null unique,
  device_group text,
  initial_policy_id text,
  expires_at timestamptz not null,
  max_uses integer not null default 1 check (max_uses >= 1),
  use_count integer not null default 0 check (use_count >= 0),
  consumed_at timestamptz,
  created_by text references admin_users(id),
  created_at timestamptz not null default now()
);

create table if not exists policy_generation (
  singleton boolean primary key default true check (singleton),
  generation bigint not null check (generation >= 1)
);

create table if not exists policy_drafts (
  id text primary key,
  name text not null,
  form_json jsonb not null,
  revision integer not null default 1 check (revision >= 1),
  created_by text references admin_users(id),
  updated_by text references admin_users(id),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table if not exists policy_versions (
  id text primary key,
  generation bigint not null unique check (generation >= 1),
  canonical_json text not null,
  content_sha256 text not null,
  signature text not null,
  key_id text not null default 'policy-key-1',
  published_by text references admin_users(id),
  published_at timestamptz not null default now()
);

create table if not exists policy_assignments (
  id text primary key,
  policy_version_id text not null references policy_versions(id),
  device_id text references devices(id) on delete cascade,
  device_group text,
  created_by text references admin_users(id),
  created_at timestamptz not null default now(),
  check (device_id is not null or device_group is not null)
);

create table if not exists device_health_samples (
  id text primary key,
  device_id text not null references devices(id) on delete cascade,
  state text not null,
  policy_generation bigint not null,
  payload jsonb not null default '{}'::jsonb,
  observed_at timestamptz not null,
  created_at timestamptz not null default now()
);
create index if not exists idx_device_health_device_time on device_health_samples(device_id, observed_at desc);

create table if not exists security_events (
  id text primary key,
  device_id text not null references devices(id) on delete cascade,
  sequence bigint not null check (sequence >= 0),
  event_type text not null,
  severity text not null,
  occurred_at timestamptz not null,
  summary jsonb not null,
  evidence_ref text,
  created_at timestamptz not null default now(),
  unique(device_id, sequence)
);

create table if not exists remote_tasks (
  id text primary key,
  device_id text not null references devices(id) on delete cascade,
  type text not null,
  payload jsonb not null,
  idempotency_key text not null unique,
  status text not null default 'pending' check (status in ('pending', 'leased', 'running', 'succeeded', 'failed', 'expired', 'cancelled')),
  lease_until timestamptz,
  expires_at timestamptz not null,
  created_by text references admin_users(id),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  result_json jsonb
);
create index if not exists idx_remote_tasks_device_status on remote_tasks(device_id, status, created_at);

create table if not exists scan_tasks (
  id text primary key,
  remote_task_id text references remote_tasks(id) on delete set null,
  device_id text not null references devices(id) on delete cascade,
  scan_type text not null check (scan_type in ('quick', 'full', 'custom')),
  state text not null,
  progress integer check (progress between 0 and 100),
  checked_items bigint not null default 0,
  total_items bigint,
  findings integer not null default 0,
  checkpoint_json jsonb,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table if not exists audit_log (
  id bigserial primary key,
  actor_id text references admin_users(id),
  action text not null,
  target_type text not null,
  target_id text,
  outcome text not null,
  details jsonb not null default '{}'::jsonb,
  ip_address text,
  created_at timestamptz not null default now()
);
create index if not exists idx_audit_log_created_at on audit_log(created_at desc);
