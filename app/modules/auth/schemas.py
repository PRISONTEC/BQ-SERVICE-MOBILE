from pydantic import BaseModel, Field


class DeviceRegisterRequest(BaseModel):
    username: str = Field(..., min_length=1, max_length=100)
    installation_id: str = Field(..., min_length=1, max_length=64)
    public_key_b64: str = Field(..., min_length=1)
    key_algorithm: str = Field(default="ECDSA_P256_SHA256", min_length=1, max_length=64)
    device_brand: str | None = Field(default=None, max_length=100)
    device_model: str | None = Field(default=None, max_length=150)
    android_version: str | None = Field(default=None, max_length=50)
    app_version: str | None = Field(default=None, max_length=50)


class DeviceRegisterResponse(BaseModel):
    device_id: int
    status: str
    installation_id: str
    username_requested: str


class DeviceChallengeRequest(BaseModel):
    username: str = Field(..., min_length=1, max_length=100)
    installation_id: str = Field(..., min_length=1, max_length=64)


class DeviceChallengeResponse(BaseModel):
    challenge_id: str
    challenge: str
    issued_at: int
    expires_in: int
    action: str


class UserLoginRequest(BaseModel):
    username: str = Field(..., min_length=1, max_length=100)
    password: str = Field(..., min_length=1, max_length=120)
    challenge_id: str = Field(..., min_length=1, max_length=64)
    installation_id: str = Field(..., min_length=1, max_length=64)
    signature: str = Field(..., min_length=1)


class RefreshTokenRequest(BaseModel):
    refresh_token: str = Field(..., min_length=1, max_length=512)


class UserSession(BaseModel):
    id_user: int
    username: str
    estado: str


class UserLoginResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    username: UserSession
    authorized_device_id: int


class RefreshTokenResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    authorized_device_id: int
