update admin_users
set totp_secret_ciphertext = null,
    must_enroll_totp = false,
    updated_at = now()
where totp_secret_ciphertext is not null or must_enroll_totp = true;

delete from admin_sessions
where bootstrap_only = true
  and user_id in (
    select id from admin_users where must_change_password = false
  );
