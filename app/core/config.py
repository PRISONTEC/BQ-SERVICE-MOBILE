from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    mysql_host: str = "x.x.x.x"
    mysql_port: int = 2323
    mysql_user: str = "tu_usuario"
    mysql_password: str = "tu_pass"
    mysql_database: str = "tu_bdd"
    mysql_pool_size: int = 10
    mysql_connection_timeout_seconds: int = 3
    mysql_read_timeout_seconds: int = 5
    mysql_write_timeout_seconds: int = 5

    jwt_secret_key: str = "change-me"
    jwt_algorithm: str = "HS256"
    jwt_expiration_seconds: int = 3600
    jwt_refresh_expiration_seconds: int = 2592000
    auth_challenge_ttl_seconds: int = 60
    auth_challenge_used_ttl_seconds: int = 300

    redis_url: str = "redis://localhost:6379/0"

    log_file: str = ".log/"

    CORS_ORIGINS: str = (
        "http://localhost:3000,http://127.0.0.1:3000,http://localhost:3001,"
        "http://127.0.0.1:3001,http://localhost:5173,http://127.0.0.1:5173"
    )

    @property
    def cors_origins_list(self) -> list[str]:
        return [origin.strip() for origin in self.CORS_ORIGINS.split(",")]

    class Config:
        env_file = ".env"


settings = Settings()
