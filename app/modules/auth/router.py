import logging

from fastapi import APIRouter, Depends, HTTPException, Request

from app.modules.auth.backend import AuthBackend
from app.modules.auth.challenges import RedisChallengeStore
from app.modules.auth.exceptions import AuthError
from app.modules.auth.repository import MySQLAuthRepository
from app.modules.auth.schemas import (
    DeviceChallengeRequest,
    DeviceChallengeResponse,
    DeviceRegisterRequest,
    DeviceRegisterResponse,
    RefreshTokenRequest,
    RefreshTokenResponse,
    UserLoginRequest,
    UserLoginResponse,
)

logger = logging.getLogger("app_bqs.requests")

router = APIRouter(prefix="/auth", tags=["Auth"])


def get_auth_backend() -> AuthBackend:
    return AuthBackend(MySQLAuthRepository(), RedisChallengeStore())


def _detail(exc: AuthError) -> dict[str, str]:
    return {
        "code": exc.code,
        "message": exc.message,
    }


@router.post("/device/register", response_model=DeviceRegisterResponse)
def device_register(
    payload: DeviceRegisterRequest,
    backend: AuthBackend = Depends(get_auth_backend),
):
    try:
        return backend.register_device(
            username=payload.username,
            installation_id=payload.installation_id,
            public_key_b64=payload.public_key_b64,
            key_algorithm=payload.key_algorithm,
            device_brand=payload.device_brand,
            device_model=payload.device_model,
            android_version=payload.android_version,
            app_version=payload.app_version,
        )
    except AuthError as exc:
        logger.warning("Device register failed: %s", payload.username)
        raise HTTPException(status_code=exc.status_code, detail=_detail(exc))


@router.post("/device/challenge", response_model=DeviceChallengeResponse)
async def device_challenge(
    payload: DeviceChallengeRequest,
    request: Request,
    backend: AuthBackend = Depends(get_auth_backend),
):
    try:
        return await backend.create_login_challenge(
            username=payload.username,
            installation_id=payload.installation_id,
            client_ip=request.client.host if request.client else None,
            user_agent=request.headers.get("user-agent"),
        )
    except AuthError as exc:
        logger.warning("Challenge failed: %s", payload.username)
        raise HTTPException(status_code=exc.status_code, detail=_detail(exc))


@router.post("/login", response_model=UserLoginResponse)
async def user_login(
    payload: UserLoginRequest,
    request: Request,
    backend: AuthBackend = Depends(get_auth_backend),
):
    try:
        return await backend.login(
            username=payload.username,
            password=payload.password,
            challenge_id=payload.challenge_id,
            installation_id=payload.installation_id,
            signature_b64=payload.signature,
            client_ip=request.client.host if request.client else None,
            user_agent=request.headers.get("user-agent"),
        )
    except AuthError as exc:
        logger.warning("User login failed: %s", payload.username)
        raise HTTPException(status_code=exc.status_code, detail=_detail(exc))


@router.post("/refresh", response_model=RefreshTokenResponse)
def refresh_session(
    payload: RefreshTokenRequest,
    request: Request,
    backend: AuthBackend = Depends(get_auth_backend),
):
    try:
        return backend.refresh(
            refresh_token=payload.refresh_token,
            client_ip=request.client.host if request.client else None,
            user_agent=request.headers.get("user-agent"),
        )
    except AuthError as exc:
        logger.warning("Refresh failed")
        raise HTTPException(status_code=exc.status_code, detail=_detail(exc))


@router.post("/user/login")
def legacy_login_disabled():
    raise HTTPException(
        status_code=410,
        detail={
            "code": "LEGACY_LOGIN_DISABLED",
            "message": "El login legado fue deshabilitado. Use /auth/device/challenge y /auth/login.",
        },
    )
