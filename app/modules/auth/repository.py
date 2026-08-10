import json
from typing import Any

from app.db.mysql import get_conn
from app.modules.auth.exceptions import AuthError


class MySQLAuthRepository:
    def get_user_by_username(self, username: str) -> dict[str, Any] | None:
        conn = get_conn()
        cursor = conn.cursor(dictionary=True)
        try:
            cursor.execute(
                """
                SELECT
                    id AS id_user,
                    username,
                    password AS pin_hash,
                    last_login,
                    id_perfil,
                    estado
                FROM app_users
                WHERE username = %s
                LIMIT 1
                """,
                (username,),
            )
            return cursor.fetchone()
        finally:
            cursor.close()
            conn.close()

    def get_device_by_installation_id(self, installation_id: str) -> dict[str, Any] | None:
        conn = get_conn()
        cursor = conn.cursor(dictionary=True)
        try:
            cursor.execute(
                """
                SELECT
                    d.id,
                    d.user_id,
                    d.username_requested,
                    d.installation_id,
                    d.public_key_b64,
                    d.key_algorithm,
                    d.status,
                    u.username AS assigned_username
                FROM authorized_devices d
                LEFT JOIN app_users u ON u.id = d.user_id
                WHERE d.installation_id = %s
                LIMIT 1
                """,
                (installation_id,),
            )
            return cursor.fetchone()
        finally:
            cursor.close()
            conn.close()

    def create_or_update_pending_device(
        self,
        *,
        username_requested: str,
        installation_id: str,
        public_key_b64: str,
        key_algorithm: str,
        device_brand: str | None,
        device_model: str | None,
        android_version: str | None,
        app_version: str | None,
        now: int,
    ) -> dict[str, Any]:
        conn = get_conn()
        cursor = conn.cursor(dictionary=True)
        try:
            cursor.execute(
                """
                SELECT id, public_key_b64, status
                FROM authorized_devices
                WHERE installation_id = %s
                LIMIT 1
                """,
                (installation_id,),
            )
            existing = cursor.fetchone()

            if existing:
                if existing["public_key_b64"] != public_key_b64:
                    raise AuthError(
                        "DEVICE_KEY_MISMATCH",
                        "La instalación ya está registrada con otra clave.",
                        409,
                    )

                cursor.execute(
                    """
                    UPDATE authorized_devices
                    SET username_requested = %s,
                        device_brand = %s,
                        device_model = %s,
                        android_version = %s,
                        app_version = %s,
                        updated_at = %s
                    WHERE id = %s
                    """,
                    (
                        username_requested,
                        device_brand,
                        device_model,
                        android_version,
                        app_version,
                        now,
                        existing["id"],
                    ),
                )
            else:
                cursor.execute(
                    """
                    INSERT INTO authorized_devices (
                        user_id,
                        username_requested,
                        installation_id,
                        public_key_b64,
                        key_algorithm,
                        device_brand,
                        device_model,
                        android_version,
                        app_version,
                        status,
                        created_at,
                        updated_at
                    ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, 'PENDIENTE', %s, %s)
                    """,
                    (
                        None,
                        username_requested,
                        installation_id,
                        public_key_b64,
                        key_algorithm,
                        device_brand,
                        device_model,
                        android_version,
                        app_version,
                        now,
                        now,
                    ),
                )

            cursor.execute(
                """
                SELECT id, username_requested, installation_id, status
                FROM authorized_devices
                WHERE installation_id = %s
                LIMIT 1
                """,
                (installation_id,),
            )
            return cursor.fetchone()
        finally:
            cursor.close()
            conn.close()

    def insert_refresh_token(
        self,
        *,
        user_id: int,
        authorized_device_id: int,
        token_hash: str,
        token_family_id: str,
        issued_at: int,
        expires_at: int,
        client_ip: str | None,
    ) -> None:
        conn = get_conn()
        cursor = conn.cursor()
        try:
            cursor.execute(
                """
                INSERT INTO refresh_tokens (
                    user_id,
                    authorized_device_id,
                    token_hash,
                    token_family_id,
                    issued_at,
                    expires_at,
                    created_ip,
                    last_used_at
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    user_id,
                    authorized_device_id,
                    token_hash,
                    token_family_id,
                    issued_at,
                    expires_at,
                    client_ip,
                    issued_at,
                ),
            )
        finally:
            cursor.close()
            conn.close()

    def rotate_refresh_token(
        self,
        *,
        token_hash: str,
        replacement_token_hash: str,
        replacement_expires_at: int,
        now: int,
        client_ip: str | None,
    ) -> dict[str, Any]:
        conn = get_conn()
        conn.start_transaction()
        cursor = conn.cursor(dictionary=True)
        try:
            cursor.execute(
                """
                SELECT
                    rt.id,
                    rt.user_id,
                    rt.authorized_device_id,
                    rt.token_family_id,
                    rt.expires_at,
                    rt.revoked_at,
                    d.status AS device_status
                FROM refresh_tokens rt
                JOIN authorized_devices d ON d.id = rt.authorized_device_id
                WHERE rt.token_hash = %s
                LIMIT 1
                FOR UPDATE
                """,
                (token_hash,),
            )
            row = cursor.fetchone()
            if not row:
                raise AuthError("INVALID_REFRESH_TOKEN", "Refresh token inválido.", 401)

            if row["revoked_at"] is not None:
                raise AuthError("REFRESH_TOKEN_REVOKED", "Refresh token revocado.", 401)

            if row["expires_at"] <= now:
                raise AuthError("REFRESH_TOKEN_EXPIRED", "Refresh token expirado.", 401)

            if row["device_status"] == "BLOQUEADO":
                cursor.execute(
                    """
                    UPDATE refresh_tokens
                    SET revoked_at = %s,
                        revoke_reason = 'DEVICE_BLOCKED'
                    WHERE authorized_device_id = %s
                      AND revoked_at IS NULL
                    """,
                    (now, row["authorized_device_id"]),
                )
                raise AuthError("DEVICE_BLOCKED", "El dispositivo está bloqueado.", 403)

            if row["device_status"] != "ACTIVO":
                raise AuthError(
                    "DEVICE_PENDING",
                    "El dispositivo no está autorizado para refrescar sesión.",
                    403,
                )

            cursor.execute(
                """
                UPDATE refresh_tokens
                SET revoked_at = %s,
                    revoke_reason = 'ROTATED'
                WHERE id = %s
                  AND revoked_at IS NULL
                """,
                (now, row["id"]),
            )
            if cursor.rowcount != 1:
                raise AuthError("REFRESH_TOKEN_REVOKED", "Refresh token revocado.", 401)

            cursor.execute(
                """
                INSERT INTO refresh_tokens (
                    user_id,
                    authorized_device_id,
                    token_hash,
                    token_family_id,
                    issued_at,
                    expires_at,
                    created_ip,
                    last_used_at
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    row["user_id"],
                    row["authorized_device_id"],
                    replacement_token_hash,
                    row["token_family_id"],
                    now,
                    replacement_expires_at,
                    client_ip,
                    now,
                ),
            )
            new_id = cursor.lastrowid
            cursor.execute(
                """
                UPDATE refresh_tokens
                SET replaced_by_token_id = %s,
                    last_used_at = %s
                WHERE id = %s
                """,
                (new_id, now, row["id"]),
            )
            conn.commit()
            return {
                "user_id": row["user_id"],
                "authorized_device_id": row["authorized_device_id"],
            }
        except Exception:
            conn.rollback()
            raise
        finally:
            cursor.close()
            conn.close()

    def mark_device_login_success(
        self,
        *,
        authorized_device_id: int,
        user_id: int,
        now: int,
        client_ip: str | None,
    ) -> None:
        conn = get_conn()
        cursor = conn.cursor()
        try:
            cursor.execute(
                """
                UPDATE authorized_devices
                SET last_seen_at = %s,
                    last_login_at = %s,
                    last_login_ip = %s,
                    updated_at = %s
                WHERE id = %s
                """,
                (now, now, client_ip, now, authorized_device_id),
            )
            cursor.execute(
                """
                UPDATE app_users
                SET last_login = %s
                WHERE id = %s
                """,
                (now, user_id),
            )
        finally:
            cursor.close()
            conn.close()

    def log_auth_rejection(
        self,
        *,
        username: str | None,
        installation_id: str | None,
        authorized_device_id: int | None,
        reason_code: str,
        action: str,
        client_ip: str | None,
        user_agent: str | None,
        challenge_id: str | None,
        details_json: dict[str, Any] | None,
        now: int,
    ) -> None:
        conn = get_conn()
        cursor = conn.cursor()
        try:
            cursor.execute(
                """
                INSERT INTO auth_rejections (
                    username,
                    installation_id,
                    authorized_device_id,
                    reason_code,
                    action,
                    client_ip,
                    user_agent,
                    challenge_id,
                    created_at,
                    details_json
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    username,
                    installation_id,
                    authorized_device_id,
                    reason_code,
                    action,
                    client_ip,
                    user_agent,
                    challenge_id,
                    now,
                    json.dumps(details_json) if details_json is not None else None,
                ),
            )
        finally:
            cursor.close()
            conn.close()
