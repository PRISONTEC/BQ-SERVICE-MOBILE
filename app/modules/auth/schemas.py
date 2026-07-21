from pydantic import BaseModel, Field


class UserLoginRequest(BaseModel):
    username: str = Field(..., min_length=1, max_length=20)
    password: str = Field(..., min_length=1, max_length=120)


class UserSession(BaseModel):
    id_user: int
    username: str
    estado: str


class UserLoginResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    username: UserSession
