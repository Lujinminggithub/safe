create table deployment_audit_outbox (
  id text primary key,
  actor_id text references admin_users(id),
  action text not null,
  target_type text not null,
  target_id text,
  outcome text not null check (outcome in ('success', 'failed', 'denied')),
  details jsonb not null,
  ip_address text,
  attempt_count integer not null default 0 check (attempt_count >= 0),
  next_attempt_at timestamptz not null default now(),
  created_at timestamptz not null default now()
);

create index idx_deployment_audit_outbox_retry on deployment_audit_outbox(next_attempt_at, created_at);
