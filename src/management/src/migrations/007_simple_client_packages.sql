create table client_package_releases (
  id text primary key,
  tenant_id text not null,
  version text not null,
  executable_name text not null,
  executable_sha256 text not null check (executable_sha256 ~ '^[a-f0-9]{64}$'),
  executable_size bigint not null check (executable_size > 0),
  executable_object_key text not null,
  zip_name text not null,
  zip_sha256 text not null check (zip_sha256 ~ '^[a-f0-9]{64}$'),
  zip_size bigint not null check (zip_size > 0),
  zip_object_key text not null,
  bootstrap_json jsonb not null,
  created_by text not null references admin_users(id),
  created_at timestamptz not null default now(),
  unique(tenant_id, version),
  unique(tenant_id, executable_sha256),
  unique(id, tenant_id)
);

create table client_package_current (
  tenant_id text primary key,
  release_id text not null,
  updated_by text references admin_users(id),
  updated_at timestamptz not null default now(),
  foreign key (release_id, tenant_id) references client_package_releases(id, tenant_id)
);

create table device_installations (
  id text primary key,
  tenant_id text not null,
  device_id text not null references devices(id) on delete cascade,
  installation_id text not null,
  public_key_sha256 text not null check (public_key_sha256 ~ '^[a-f0-9]{64}$'),
  certificate_id text not null references device_certificates(id),
  created_at timestamptz not null default now(),
  unique(device_id, installation_id)
);
