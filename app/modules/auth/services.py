import logging

from app.db.mysql import get_conn
from app.modules.auth.security import create_access_token, verify_password

logger = logging.getLogger("app_bqs.requests")


def login_user(user_name: str, password: str) -> dict:

    conn = get_conn()
    cursor = conn.cursor(dictionary=True)

    try:
        cursor.execute(
            """
            SELECT
                id as id_user, username, password as pin_hash, last_login , id_perfil, estado
            FROM app_users a_u
            WHERE a_u.username = %s
            LIMIT 1
            """,
            (user_name,),
        )
        user = cursor.fetchone()

        logger.info(f"User login attempt: {user_name}, user found: {user is not None}")

        if not user or not verify_password(password, user["pin_hash"]):
            logger.warning(f"User login failed: {user_name}")
            raise ValueError("Código o password incorrectos.")

        if user["estado"] not in ("ACTIVO", "LIBRE"):
            logger.warning(f"User login failed: {user_name}, estado: {user['estado']}")
            raise ValueError(f"El usuario no está habilitado. Estado: {user['estado']}")

        access_token = create_access_token(id_user=user["id_user"])

        return {
            "access_token": access_token,
            "token_type": "bearer",
            "username": {
                "id_user": user["id_user"],
                "username": user["username"],
                "estado": user["estado"],
            },
        }

    finally:
        cursor.close()
        conn.close()
