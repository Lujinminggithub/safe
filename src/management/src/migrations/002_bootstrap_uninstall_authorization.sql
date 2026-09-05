alter table admin_users add column if not exists must_change_password boolean not null default false;
alter table admin_users add column if not exists must_enroll_totp boolean not null default false;
alter table admin_sessions add column if not exists bootstrap_only boolean not null default false;
alter table devices add column if not exists installation_id text;

create table if not exists uninstall_authorizations (
  id text primary key,
  code_hash text not null unique,
  device_id text not null references devices(id) on delete cascade,
  installation_id text not null,
  expires_at timestamptz not null,
  used_at timestamptz,
  failed_attempts integer not null default 0 check (failed_attempts >= 0),
  locked_until timestamptz,
  created_by text not null references admin_users(id),
  reason text not null check (reason <> ''),
  created_at timestamptz not null default now()
);
create index if not exists idx_uninstall_authorizations_device_installation_expires
  on uninstall_authorizations(device_id, installation_id, expires_at);

create table if not exists uninstall_authorization_attempts (
  id bigserial primary key,
  authorization_id text references uninstall_authorizations(id) on delete cascade,
  device_id text not null references devices(id) on delete cascade,
  outcome text not null check (outcome in ('success', 'invalid', 'expired', 'locked', 'used')),
  attempted_at timestamptz not null default now()
);
create index if not exists idx_uninstall_authorization_attempts_authorization_time
  on uninstall_authorization_attempts(authorization_id, attempted_at desc);

create table if not exists offline_uninstall_nonces (
  id text primary key,
  nonce_hash text not null unique,
  device_id text not null references devices(id) on delete cascade,
  installation_id text not null,
  expires_at timestamptz not null,
  used_at timestamptz,
  created_at timestamptz not null default now()
);
create index if not exists idx_offline_uninstall_nonces_device_installation_expires
  on offline_uninstall_nonces(device_id, installation_id, expires_at);
