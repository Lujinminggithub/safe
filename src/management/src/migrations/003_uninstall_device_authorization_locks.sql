create table if not exists uninstall_device_authorization_locks (
  device_id text primary key references devices(id) on delete cascade,
  failed_attempts integer not null default 0 check (failed_attempts >= 0),
  locked_until timestamptz,
  updated_at timestamptz not null default now(),
  check (locked_until is null or failed_attempts >= 5)
);
