import base64
import json
import secrets
import time
import uuid
from typing import Any

from app.core.config import settings
from app.db.redis import get_redis


class RedisChallengeStore:
    async def create(
        self,
        *,
        username: str,
        installation_id: str,
        action: str,
    ) -> dict[str, Any]:
        challenge_id = str(uuid.uuid4())
        challenge_value = base64.b64encode(secrets.token_bytes(32)).decode("ascii")
        issued_at = int(time.time())

        payload = {
            "challenge_id": challenge_id,
            "challenge": challenge_value,
            "username": username,
            "installation_id": installation_id,
            "action": action,
            "issued_at": issued_at,
        }

        redis = get_redis()
        await redis.set(
            self._challenge_key(challenge_id),
            json.dumps(payload),
            ex=settings.auth_challenge_ttl_seconds,
        )
        return payload

    async def consume(self, challenge_id: str) -> tuple[str, dict[str, Any] | None]:
        redis = get_redis()
        result = await redis.eval(
            """
            local challenge_key = KEYS[1]
            local used_key = KEYS[2]
            local used_ttl = tonumber(ARGV[1])

            if redis.call('EXISTS', challenge_key) == 0 then
              if redis.call('EXISTS', used_key) == 1 then
                return { 'USED' }
              end
              return { 'MISSING' }
            end

            local payload = redis.call('GET', challenge_key)
            redis.call('DEL', challenge_key)
            redis.call('SETEX', used_key, used_ttl, '1')

            return { 'OK', payload }
            """,
            2,
            self._challenge_key(challenge_id),
            self._used_key(challenge_id),
            settings.auth_challenge_used_ttl_seconds,
        )

        state = result[0]
        if state != "OK":
            return state, None

        return state, json.loads(result[1])

    @staticmethod
    def _challenge_key(challenge_id: str) -> str:
        return f"auth:challenge:{challenge_id}"

    @staticmethod
    def _used_key(challenge_id: str) -> str:
        return f"auth:challenge-used:{challenge_id}"
