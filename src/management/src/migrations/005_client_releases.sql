create table client_releases (
  id text primary key,
  tenant_id text not null,
  version text not null,
  executable_name text not null,
  executable_sha256 text not null check (executable_sha256 ~ '^[a-f0-9]{64}$'),
  executable_size bigint not null check (executable_size > 0),
  executable_object_key text not null,
  sidecar_name text not null,
  sidecar_sha256 text not null check (sidecar_sha256 ~ '^[a-f0-9]{64}$'),
  sidecar_size bigint not null check (sidecar_size > 0),
  sidecar_object_key text not null,
  signer_fingerprint_sha256 text not null check (signer_fingerprint_sha256 ~ '^[a-f0-9]{64}$'),
  sidecar_metadata jsonb not null,
  status text not null check (status in ('draft', 'published', 'disabled')),
  created_by text references admin_users(id),
  created_at timestamptz not null default now(),
  published_at timestamptz,
  disabled_at timestamptz,
  unique(tenant_id, version),
  unique(tenant_id, executable_sha256, sidecar_sha256)
);

alter table enrollment_tokens add column client_release_id text references client_releases(id);
alter table enrollment_tokens add column revoked_at timestamptz;
