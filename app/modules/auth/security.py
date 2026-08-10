import logging
import time
from typing import Any

import bcrypt
from jose import ExpiredSignatureError, JWTError, jwt

from app.core.config import settings

logger = logging.getLogger("app_bqs.requests")


class InvalidTokenError(Exception):
    pass


class ExpiredTokenError(InvalidTokenError):
    pass


def decode_access_token(token: str) -> dict[str, Any]:
    try:
        payload = jwt.decode(
            token,
            settings.jwt_secret_key,
            algorithms=[settings.jwt_algorithm],
        )

    except ExpiredSignatureError as exc:
        raise ExpiredTokenError("El token ha expirado.") from exc

    except JWTError as exc:
        raise InvalidTokenError("El token no es válido.") from exc

    subject = payload.get("sub")
    token_type = payload.get("type")

    if subject is None:
        raise InvalidTokenError("El token no contiene un usuario.")

    if token_type != "usuario":
        raise InvalidTokenError("Tipo de token incorrecto.")

    return payload


def verify_password(
    password: str,
    password_hash: str,
) -> bool:
    try:
        coinciden = bcrypt.checkpw(
            password.encode("utf-8"),
            password_hash.encode("utf-8"),
        )

        logger.info(
            "Password verification result: %s",
            coinciden,
        )

        return coinciden

    except (ValueError, TypeError) as exc:
        logger.error(
            "Error verificando password: %s",
            exc,
        )
        return False


def create_access_token(*, id_user: int, authorized_device_id: int) -> str:
    now = int(time.time())

    payload = {
        "sub": str(id_user),
        "authorized_device_id": authorized_device_id,
        "iat": now,
        "exp": now + settings.jwt_expiration_seconds,
        "type": "usuario",
    }

    return jwt.encode(
        payload,
        settings.jwt_secret_key,
        algorithm=settings.jwt_algorithm,
    )
