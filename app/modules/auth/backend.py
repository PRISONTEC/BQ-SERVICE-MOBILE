import asyncio
import hashlib
import logging
import secrets
import time
import uuid
from typing import Any, Protocol

from app.core.config import settings
from app.modules.auth.device_crypto import (
    build_login_signature_payload,
    verify_device_signature,
)
from app.modules.auth.exceptions import AuthError
from app.modules.auth.security import create_access_token, verify_password

logger = logging.getLogger("app_bqs.requests")


class AuthRepository(Protocol):
    def get_user_by_username(self, username: str) -> dict[str, Any] | None: ...

    def get_device_by_installation_id(
        self,
        installation_id: str,
    ) -> dict[str, Any] | None: ...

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
    ) -> dict[str, Any]: ...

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
    ) -> None: ...

    def rotate_refresh_token(
        self,
        *,
        token_hash: str,
        replacement_token_hash: str,
        replacement_expires_at: int,
        now: int,
        client_ip: str | None,
    ) -> dict[str, Any]: ...

    def mark_device_login_success(
        self,
        *,
        authorized_device_id: int,
        user_id: int,
        now: int,
        client_ip: str | None,
    ) -> None: ...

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
    ) -> None: ...


class ChallengeStore(Protocol):
    async def create(
        self,
        *,
        username: str,
        installation_id: str,
        action: str,
    ) -> dict[str, Any]: ...

    async def consume(self, challenge_id: str) -> tuple[str, dict[str, Any] | None]: ...


class AuthBackend:
    def __init__(self, repository: AuthRepository, challenge_store: ChallengeStore):
        self.repository = repository
        self.challenge_store = challenge_store

    def register_device(
        self,
        *,
        username: str,
        installation_id: str,
        public_key_b64: str,
        key_algorithm: str,
        device_brand: str | None,
        device_model: str | None,
        android_version: str | None,
        app_version: str | None,
    ) -> dict[str, Any]:
        now = int(time.time())
        device = self.repository.create_or_update_pending_device(
            username_requested=username,
            installation_id=installation_id,
            public_key_b64=public_key_b64,
            key_algorithm=key_algorithm,
            device_brand=device_brand,
            device_model=device_model,
            android_version=android_version,
            app_version=app_version,
            now=now,
        )
        return {
            "device_id": device["id"],
            "status": device["status"],
            "installation_id": device["installation_id"],
            "username_requested": device["username_requested"],
        }

    async def create_login_challenge(
        self,
        *,
        username: str,
        installation_id: str,
        client_ip: str | None,
        user_agent: str | None,
    ) -> dict[str, Any]:
        now = int(time.time())
        device = await asyncio.to_thread(
            self.repository.get_device_by_installation_id,
            installation_id,
        )
        self._ensure_device_allowed_for_login(
            device=device,
            username=username,
            installation_id=installation_id,
            action="LOGIN_CHALLENGE",
            client_ip=client_ip,
            user_agent=user_agent,
            challenge_id=None,
            now=now,
        )

        challenge = await self.challenge_store.create(
            username=username,
            installation_id=installation_id,
            action="LOGIN",
        )
        return {
            "challenge_id": challenge["challenge_id"],
            "challenge": challenge["challenge"],
            "issued_at": challenge["issued_at"],
            "expires_in": settings.auth_challenge_ttl_seconds,
            "action": "LOGIN",
        }

    async def login(
        self,
        *,
        username: str,
        password: str,
        challenge_id: str,
        installation_id: str,
        signature_b64: str,
        client_ip: str | None,
        user_agent: str | None,
    ) -> dict[str, Any]:
        now = int(time.time())
        device = await asyncio.to_thread(
            self.repository.get_device_by_installation_id,
            installation_id,
        )
        self._ensure_device_allowed_for_login(
            device=device,
            username=username,
            installation_id=installation_id,
            action="LOGIN",
            client_ip=client_ip,
            user_agent=user_agent,
            challenge_id=challenge_id,
            now=now,
        )

        challenge_state, challenge_payload = await self.challenge_store.consume(challenge_id)
        if challenge_state == "MISSING":
            self._reject(
                code="CHALLENGE_EXPIRED",
                message="El challenge expiró o no existe.",
                username=username,
                installation_id=installation_id,
                authorized_device_id=device["id"],
                action="LOGIN",
                client_ip=client_ip,
                user_agent=user_agent,
                challenge_id=challenge_id,
                now=now,
            )

        if challenge_state == "USED":
            self._reject(
                code="CHALLENGE_ALREADY_USED",
                message="El challenge ya fue utilizado.",
                username=username,
                installation_id=installation_id,
                authorized_device_id=device["id"],
                action="LOGIN",
                client_ip=client_ip,
                user_agent=user_agent,
                challenge_id=challenge_id,
                now=now,
            )

        assert challenge_payload is not None

        if (
            challenge_payload["username"] != username
            or challenge_payload["installation_id"] != installation_id
            or challenge_payload["action"] != "LOGIN"
            or challenge_payload["challenge_id"] != challenge_id
        ):
            self._reject(
                code="INVALID_DEVICE_SIGNATURE",
                message="El payload firmado no coincide con el challenge emitido.",
                username=username,
                installation_id=installation_id,
                authorized_device_id=device["id"],
                action="LOGIN",
                client_ip=client_ip,
                user_agent=user_agent,
                challenge_id=challenge_id,
                now=now,
            )

        user = await asyncio.to_thread(
            self.repository.get_user_by_username,
            username,
        )
        is_valid_password = bool(
            user
            and await asyncio.to_thread(
                verify_password,
                password,
                user["pin_hash"],
            )
        )
        if not user or not is_valid_password:
            self._reject(
                code="INVALID_CREDENTIALS",
                message="Código o password incorrectos.",
                username=username,
                installation_id=installation_id,
                authorized_device_id=device["id"],
                action="LOGIN",
                client_ip=client_ip,
                user_agent=user_agent,
                challenge_id=challenge_id,
                now=now,
            )

        if user["estado"] not in ("ACTIVO", "LIBRE"):
            self._reject(
                code="USER_DISABLED",
                message=f"El usuario no está habilitado. Estado: {user['estado']}",
                username=username,
                installation_id=installation_id,
                authorized_device_id=device["id"],
                action="LOGIN",
                client_ip=client_ip,
                user_agent=user_agent,
                challenge_id=challenge_id,
                now=now,
            )

        if device["user_id"] != user["id_user"]:
            self._reject(
                code="DEVICE_ASSIGNED_TO_ANOTHER_USER",
                message="El dispositivo está asignado a otro usuario.",
                username=username,
                installation_id=installation_id,
                authorized_device_id=device["id"],
                action="LOGIN",
                client_ip=client_ip,
                user_agent=user_agent,
                challenge_id=challenge_id,
                now=now,
            )

        signed_payload = build_login_signature_payload(
            challenge_id=challenge_id,
            challenge_value=challenge_payload["challenge"],
            installation_id=installation_id,
            username=username,
            issued_at=challenge_payload["issued_at"],
        )
        is_valid_signature = await asyncio.to_thread(
            verify_device_signature,
            public_key_b64=device["public_key_b64"],
            payload=signed_payload,
            signature_b64=signature_b64,
        )
        if not is_valid_signature:
            self._reject(
                code="INVALID_DEVICE_SIGNATURE",
                message="La firma del dispositivo no es válida.",
                username=username,
                installation_id=installation_id,
                authorized_device_id=device["id"],
                action="LOGIN",
                client_ip=client_ip,
                user_agent=user_agent,
                challenge_id=challenge_id,
                now=now,
            )

        access_token = create_access_token(
            id_user=user["id_user"],
            authorized_device_id=device["id"],
        )
        refresh_token = secrets.token_urlsafe(48)
        refresh_token_hash = hashlib.sha256(refresh_token.encode("utf-8")).hexdigest()
        refresh_expires_at = now + settings.jwt_refresh_expiration_seconds
        await asyncio.to_thread(
            self.repository.insert_refresh_token,
            user_id=user["id_user"],
            authorized_device_id=device["id"],
            token_hash=refresh_token_hash,
            token_family_id=str(uuid.uuid4()),
            issued_at=now,
            expires_at=refresh_expires_at,
            client_ip=client_ip,
        )
        await asyncio.to_thread(
            self.repository.mark_device_login_success,
            authorized_device_id=device["id"],
            user_id=user["id_user"],
            now=now,
            client_ip=client_ip,
        )

        return {
            "access_token": access_token,
            "refresh_token": refresh_token,
            "token_type": "bearer",
            "username": {
                "id_user": user["id_user"],
                "username": user["username"],
                "estado": user["estado"],
            },
            "authorized_device_id": device["id"],
        }

    def refresh(
        self,
        *,
        refresh_token: str,
        client_ip: str | None,
        user_agent: str | None,
    ) -> dict[str, Any]:
        now = int(time.time())
        replacement_token = secrets.token_urlsafe(48)
        replacement_hash = hashlib.sha256(
            replacement_token.encode("utf-8")
        ).hexdigest()

        try:
            rotated = self.repository.rotate_refresh_token(
                token_hash=hashlib.sha256(refresh_token.encode("utf-8")).hexdigest(),
                replacement_token_hash=replacement_hash,
                replacement_expires_at=now + settings.jwt_refresh_expiration_seconds,
                now=now,
                client_ip=client_ip,
            )
        except AuthError as exc:
            self.repository.log_auth_rejection(
                username=None,
                installation_id=None,
                authorized_device_id=None,
                reason_code=exc.code,
                action="REFRESH",
                client_ip=client_ip,
                user_agent=user_agent,
                challenge_id=None,
                details_json=None,
                now=now,
            )
            raise

        access_token = create_access_token(
            id_user=rotated["user_id"],
            authorized_device_id=rotated["authorized_device_id"],
        )
        return {
            "access_token": access_token,
            "refresh_token": replacement_token,
            "token_type": "bearer",
            "authorized_device_id": rotated["authorized_device_id"],
        }

    def _ensure_device_allowed_for_login(
        self,
        *,
        device: dict[str, Any] | None,
        username: str,
        installation_id: str,
        action: str,
        client_ip: str | None,
        user_agent: str | None,
        challenge_id: str | None,
        now: int,
    ) -> dict[str, Any]:
        if not device:
            self._reject(
                code="DEVICE_NOT_REGISTERED",
                message="El dispositivo no está registrado.",
                username=username,
                installation_id=installation_id,
                authorized_device_id=None,
                action=action,
                client_ip=client_ip,
                user_agent=user_agent,
                challenge_id=challenge_id,
                now=now,
            )

        assert device is not None
        if device["status"] == "PENDIENTE":
            self._reject(
                code="DEVICE_PENDING",
                message="El dispositivo está pendiente de autorización.",
                username=username,
                installation_id=installation_id,
                authorized_device_id=device["id"],
                action=action,
                client_ip=client_ip,
                user_agent=user_agent,
                challenge_id=challenge_id,
                now=now,
            )

        if device["status"] == "BLOQUEADO":
            self._reject(
                code="DEVICE_BLOCKED",
                message="El dispositivo está bloqueado.",
                username=username,
                installation_id=installation_id,
                authorized_device_id=device["id"],
                action=action,
                client_ip=client_ip,
                user_agent=user_agent,
                challenge_id=challenge_id,
                now=now,
            )

        if device["assigned_username"] and device["assigned_username"] != username:
            self._reject(
                code="DEVICE_ASSIGNED_TO_ANOTHER_USER",
                message="El dispositivo está asignado a otro usuario.",
                username=username,
                installation_id=installation_id,
                authorized_device_id=device["id"],
                action=action,
                client_ip=client_ip,
                user_agent=user_agent,
                challenge_id=challenge_id,
                now=now,
            )
        return device

    def _reject(
        self,
        *,
        code: str,
        message: str,
        username: str | None,
        installation_id: str | None,
        authorized_device_id: int | None,
        action: str,
        client_ip: str | None,
        user_agent: str | None,
        challenge_id: str | None,
        now: int,
    ) -> None:
        self.repository.log_auth_rejection(
            username=username,
            installation_id=installation_id,
            authorized_device_id=authorized_device_id,
            reason_code=code,
            action=action,
            client_ip=client_ip,
            user_agent=user_agent,
            challenge_id=challenge_id,
            details_json=None,
            now=now,
        )
        raise AuthError(code, message, 400)
