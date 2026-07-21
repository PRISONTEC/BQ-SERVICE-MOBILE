import logging

from fastapi import APIRouter, HTTPException

from app.modules.auth.schemas import UserLoginRequest, UserLoginResponse
from app.modules.auth.services import login_user

logger = logging.getLogger("app_bqs.requests")

router = APIRouter(prefix="/auth", tags=["Auth"])


@router.post("/user/login", response_model=UserLoginResponse)
def user_login(payload: UserLoginRequest):
    try:
        return login_user(payload.username, payload.password)
    except ValueError as e:
        logger.warning(f"User login failed: {payload.username}")
        raise HTTPException(status_code=400, detail=str(e))
