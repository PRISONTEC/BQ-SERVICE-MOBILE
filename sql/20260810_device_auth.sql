START TRANSACTION;

CREATE TABLE IF NOT EXISTS authorized_devices (
  id BIGINT NOT NULL AUTO_INCREMENT,
  user_id INT DEFAULT NULL,
  username_requested VARCHAR(100) NOT NULL,
  installation_id CHAR(36) NOT NULL,
  public_key_b64 TEXT NOT NULL,
  key_algorithm ENUM('ECDSA_P256_SHA256') NOT NULL DEFAULT 'ECDSA_P256_SHA256',
  device_brand VARCHAR(100) DEFAULT NULL,
  device_model VARCHAR(150) DEFAULT NULL,
  android_version VARCHAR(50) DEFAULT NULL,
  app_version VARCHAR(50) DEFAULT NULL,
  status ENUM('PENDIENTE','ACTIVO','BLOQUEADO') NOT NULL DEFAULT 'PENDIENTE',
  created_at BIGINT NOT NULL,
  updated_at BIGINT NOT NULL,
  activated_at BIGINT DEFAULT NULL,
  blocked_at BIGINT DEFAULT NULL,
  last_seen_at BIGINT DEFAULT NULL,
  last_login_at BIGINT DEFAULT NULL,
  last_login_ip VARCHAR(45) DEFAULT NULL,
  block_reason VARCHAR(255) DEFAULT NULL,
  PRIMARY KEY (id),
  CONSTRAINT fk_authorized_devices_user
    FOREIGN KEY (user_id) REFERENCES app_users(id)
    ON UPDATE RESTRICT
    ON DELETE RESTRICT,
  CONSTRAINT uq_authorized_devices_installation UNIQUE (installation_id),
  INDEX idx_authorized_devices_user_id (user_id),
  INDEX idx_authorized_devices_username_requested (username_requested),
  INDEX idx_authorized_devices_status (status),
  INDEX idx_authorized_devices_created_at (created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS refresh_tokens (
  id BIGINT NOT NULL AUTO_INCREMENT,
  user_id INT NOT NULL,
  authorized_device_id BIGINT NOT NULL,
  token_hash CHAR(64) NOT NULL,
  token_family_id CHAR(36) NOT NULL,
  issued_at BIGINT NOT NULL,
  expires_at BIGINT NOT NULL,
  revoked_at BIGINT DEFAULT NULL,
  revoke_reason VARCHAR(100) DEFAULT NULL,
  replaced_by_token_id BIGINT DEFAULT NULL,
  created_ip VARCHAR(45) DEFAULT NULL,
  last_used_at BIGINT DEFAULT NULL,
  PRIMARY KEY (id),
  CONSTRAINT fk_refresh_tokens_user
    FOREIGN KEY (user_id) REFERENCES app_users(id)
    ON UPDATE RESTRICT
    ON DELETE RESTRICT,
  CONSTRAINT fk_refresh_tokens_device
    FOREIGN KEY (authorized_device_id) REFERENCES authorized_devices(id)
    ON UPDATE RESTRICT
    ON DELETE RESTRICT,
  CONSTRAINT fk_refresh_tokens_replaced_by
    FOREIGN KEY (replaced_by_token_id) REFERENCES refresh_tokens(id)
    ON UPDATE RESTRICT
    ON DELETE RESTRICT,
  CONSTRAINT uq_refresh_tokens_token_hash UNIQUE (token_hash),
  INDEX idx_refresh_tokens_user_id (user_id),
  INDEX idx_refresh_tokens_device_id (authorized_device_id),
  INDEX idx_refresh_tokens_expires_at (expires_at),
  INDEX idx_refresh_tokens_revoked_at (revoked_at),
  INDEX idx_refresh_tokens_family_id (token_family_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS auth_rejections (
  id BIGINT NOT NULL AUTO_INCREMENT,
  username VARCHAR(100) DEFAULT NULL,
  installation_id CHAR(36) DEFAULT NULL,
  authorized_device_id BIGINT DEFAULT NULL,
  reason_code VARCHAR(64) NOT NULL,
  action VARCHAR(32) NOT NULL,
  client_ip VARCHAR(45) DEFAULT NULL,
  user_agent VARCHAR(255) DEFAULT NULL,
  challenge_id CHAR(36) DEFAULT NULL,
  created_at BIGINT NOT NULL,
  details_json JSON DEFAULT NULL,
  PRIMARY KEY (id),
  CONSTRAINT fk_auth_rejections_device
    FOREIGN KEY (authorized_device_id) REFERENCES authorized_devices(id)
    ON UPDATE RESTRICT
    ON DELETE SET NULL,
  INDEX idx_auth_rejections_username (username),
  INDEX idx_auth_rejections_installation_id (installation_id),
  INDEX idx_auth_rejections_device_id (authorized_device_id),
  INDEX idx_auth_rejections_reason_code (reason_code),
  INDEX idx_auth_rejections_created_at (created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

COMMIT;

-- Activacion manual por SQL.
-- Reemplaza OPERADOR y DEVICE_ID antes de ejecutar.
UPDATE authorized_devices d
JOIN app_users u ON u.username = 'OPERADOR'
SET
  d.user_id = u.id,
  d.status = 'ACTIVO',
  d.activated_at = UNIX_TIMESTAMP(),
  d.updated_at = UNIX_TIMESTAMP(),
  d.blocked_at = NULL,
  d.block_reason = NULL
WHERE d.id = DEVICE_ID
  AND d.status = 'PENDIENTE';

-- Bloqueo manual por SQL.
UPDATE authorized_devices
SET
  status = 'BLOQUEADO',
  blocked_at = UNIX_TIMESTAMP(),
  updated_at = UNIX_TIMESTAMP(),
  block_reason = 'Bloqueo manual'
WHERE id = DEVICE_ID;

-- Revocacion manual de refresh tokens al bloquear un dispositivo.
UPDATE refresh_tokens
SET
  revoked_at = UNIX_TIMESTAMP(),
  revoke_reason = 'DEVICE_BLOCKED'
WHERE authorized_device_id = DEVICE_ID
  AND revoked_at IS NULL;
