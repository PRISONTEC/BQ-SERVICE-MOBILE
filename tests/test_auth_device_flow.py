import asyncio
import base64
import secrets
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import bcrypt
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.modules.auth.backend import AuthBackend
from app.modules.auth.device_crypto import build_login_signature_payload
from app.modules.auth.exceptions import AuthError
from app.modules.auth.router import get_auth_backend, router
from app.modules.auth.security import decode_access_token


class InMemoryChallengeStore:
    def __init__(self):
        self._lock = threading.Lock()
        self._challenges: dict[str, dict] = {}
        self._used: set[str] = set()

    async def create(self, *, username: str, installation_id: str, action: str) -> dict:
        challenge_id = secrets.token_hex(16)
        payload = {
            "challenge_id": challenge_id,
            "challenge": base64.b64encode(secrets.token_bytes(32)).decode("ascii"),
            "username": username,
            "installation_id": installation_id,
            "action": action,
            "issued_at": int(time.time()),
        }
        with self._lock:
            self._challenges[challenge_id] = payload
        return payload

    async def consume(self, challenge_id: str):
        with self._lock:
            if challenge_id in self._challenges:
                payload = self._challenges.pop(challenge_id)
                self._used.add(challenge_id)
                return "OK", payload
            if challenge_id in self._used:
                return "USED", None
            return "MISSING", None

    def expire(self, challenge_id: str) -> None:
        with self._lock:
            self._challenges.pop(challenge_id, None)


class InMemoryAuthRepository:
    def __init__(self):
        self._lock = threading.Lock()
        self.users: dict[str, dict] = {}
        self.devices_by_installation: dict[str, dict] = {}
        self.devices_by_id: dict[int, dict] = {}
        self.refresh_tokens: dict[str, dict] = {}
        self.rejections: list[dict] = []
        self._device_id = 1
        self._refresh_id = 1

    def seed_user(self, *, user_id: int, username: str, password: str, estado: str = "ACTIVO"):
        password_hash = bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode(
            "utf-8"
        )
        self.users[username] = {
            "id_user": user_id,
            "username": username,
            "pin_hash": password_hash,
            "estado": estado,
        }

    def activate_device(self, installation_id: str, user_id: int, assigned_username: str):
        device = self.devices_by_installation[installation_id]
        device["user_id"] = user_id
        device["assigned_username"] = assigned_username
        device["status"] = "ACTIVO"

    def block_device(self, installation_id: str):
        device = self.devices_by_installation[installation_id]
        device["status"] = "BLOQUEADO"

    def get_user_by_username(self, username: str):
        return self.users.get(username)

    def get_device_by_installation_id(self, installation_id: str):
        device = self.devices_by_installation.get(installation_id)
        return None if device is None else dict(device)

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
    ):
        with self._lock:
            existing = self.devices_by_installation.get(installation_id)
            if existing:
                if existing["public_key_b64"] != public_key_b64:
                    raise AuthError(
                        "DEVICE_KEY_MISMATCH",
                        "La instalación ya está registrada con otra clave.",
                        409,
                    )
                existing["username_requested"] = username_requested
                return {
                    "id": existing["id"],
                    "status": existing["status"],
                    "installation_id": existing["installation_id"],
                    "username_requested": existing["username_requested"],
                }

            device = {
                "id": self._device_id,
                "user_id": None,
                "username_requested": username_requested,
                "installation_id": installation_id,
                "public_key_b64": public_key_b64,
                "key_algorithm": key_algorithm,
                "status": "PENDIENTE",
                "assigned_username": None,
                "created_at": now,
            }
            self.devices_by_installation[installation_id] = device
            self.devices_by_id[self._device_id] = device
            self._device_id += 1
            return {
                "id": device["id"],
                "status": device["status"],
                "installation_id": device["installation_id"],
                "username_requested": device["username_requested"],
            }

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
        with self._lock:
            self.refresh_tokens[token_hash] = {
                "id": self._refresh_id,
                "user_id": user_id,
                "authorized_device_id": authorized_device_id,
                "token_family_id": token_family_id,
                "issued_at": issued_at,
                "expires_at": expires_at,
                "revoked_at": None,
                "replaced_by_token_id": None,
                "client_ip": client_ip,
            }
            self._refresh_id += 1

    def rotate_refresh_token(
        self,
        *,
        token_hash: str,
        replacement_token_hash: str,
        replacement_expires_at: int,
        now: int,
        client_ip: str | None,
    ):
        with self._lock:
            row = self.refresh_tokens.get(token_hash)
            if not row:
                raise AuthError("INVALID_REFRESH_TOKEN", "Refresh token inválido.", 401)
            if row["revoked_at"] is not None:
                raise AuthError("REFRESH_TOKEN_REVOKED", "Refresh token revocado.", 401)
            if row["expires_at"] <= now:
                raise AuthError("REFRESH_TOKEN_EXPIRED", "Refresh token expirado.", 401)

            device = self.devices_by_id[row["authorized_device_id"]]
            if device["status"] == "BLOQUEADO":
                for stored in self.refresh_tokens.values():
                    if (
                        stored["authorized_device_id"] == row["authorized_device_id"]
                        and stored["revoked_at"] is None
                    ):
                        stored["revoked_at"] = now
                raise AuthError("DEVICE_BLOCKED", "El dispositivo está bloqueado.", 403)
            if device["status"] != "ACTIVO":
                raise AuthError(
                    "DEVICE_PENDING",
                    "El dispositivo no está autorizado para refrescar sesión.",
                    403,
                )

            row["revoked_at"] = now
            replacement = {
                "id": self._refresh_id,
                "user_id": row["user_id"],
                "authorized_device_id": row["authorized_device_id"],
                "token_family_id": row["token_family_id"],
                "issued_at": now,
                "expires_at": replacement_expires_at,
                "revoked_at": None,
                "replaced_by_token_id": None,
                "client_ip": client_ip,
            }
            self.refresh_tokens[replacement_token_hash] = replacement
            row["replaced_by_token_id"] = self._refresh_id
            self._refresh_id += 1
            return {
                "user_id": row["user_id"],
                "authorized_device_id": row["authorized_device_id"],
            }

    def mark_device_login_success(
        self,
        *,
        authorized_device_id: int,
        user_id: int,
        now: int,
        client_ip: str | None,
    ) -> None:
        self.devices_by_id[authorized_device_id]["last_login_at"] = now
        self.users_by_id()[user_id]["last_login"] = now

    def users_by_id(self):
        return {user["id_user"]: user for user in self.users.values()}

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
        details_json: dict | None,
        now: int,
    ) -> None:
        self.rejections.append(
            {
                "username": username,
                "installation_id": installation_id,
                "authorized_device_id": authorized_device_id,
                "reason_code": reason_code,
                "action": action,
                "challenge_id": challenge_id,
                "created_at": now,
            }
        )


def generate_device_keypair():
    private_key = ec.generate_private_key(ec.SECP256R1())
    public_key = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return private_key, base64.b64encode(public_key).decode("ascii")


def sign_login_payload(
    *,
    private_key,
    challenge_id: str,
    challenge_value: str,
    installation_id: str,
    username: str,
    issued_at: int,
):
    payload = build_login_signature_payload(
        challenge_id=challenge_id,
        challenge_value=challenge_value,
        installation_id=installation_id,
        username=username,
        issued_at=issued_at,
    )
    signature = private_key.sign(payload, ec.ECDSA(hashes.SHA256()))
    return base64.b64encode(signature).decode("ascii")


def make_client():
    repository = InMemoryAuthRepository()
    store = InMemoryChallengeStore()
    backend = AuthBackend(repository, store)

    app = FastAPI()
    app.include_router(router)
    app.dependency_overrides[get_auth_backend] = lambda: backend
    client = TestClient(app)
    return client, repository, store


def register_device(client: TestClient, username: str, installation_id: str, public_key_b64: str):
    return client.post(
        "/auth/device/register",
        json={
            "username": username,
            "installation_id": installation_id,
            "public_key_b64": public_key_b64,
            "key_algorithm": "ECDSA_P256_SHA256",
            "device_brand": "Samsung",
            "device_model": "A55",
            "android_version": "14",
            "app_version": "1.0.1",
        },
    )


def request_challenge(client: TestClient, username: str, installation_id: str):
    return client.post(
        "/auth/device/challenge",
        json={
            "username": username,
            "installation_id": installation_id,
        },
    )


def test_first_register_creates_pending_device():
    client, repository, _ = make_client()
    _, public_key_b64 = generate_device_keypair()

    response = register_device(client, "operador1", "install-1", public_key_b64)

    assert response.status_code == 200
    payload = response.json()
    assert payload["status"] == "PENDIENTE"
    assert repository.devices_by_installation["install-1"]["status"] == "PENDIENTE"


def test_pending_device_cannot_login():
    client, repository, store = make_client()
    private_key, public_key_b64 = generate_device_keypair()
    repository.seed_user(user_id=1, username="operador1", password="1234")
    register_device(client, "operador1", "install-1", public_key_b64)

    challenge = asyncio.run(store.create(username="operador1", installation_id="install-1", action="LOGIN"))
    signature = sign_login_payload(
        private_key=private_key,
        challenge_id=challenge["challenge_id"],
        challenge_value=challenge["challenge"],
        installation_id="install-1",
        username="operador1",
        issued_at=challenge["issued_at"],
    )

    response = client.post(
        "/auth/login",
        json={
            "username": "operador1",
            "password": "1234",
            "challenge_id": challenge["challenge_id"],
            "installation_id": "install-1",
            "signature": signature,
        },
    )

    assert response.status_code == 400
    assert response.json()["detail"]["code"] == "DEVICE_PENDING"


def test_active_device_with_valid_signature_can_login_and_refresh_rotates():
    client, repository, _ = make_client()
    private_key, public_key_b64 = generate_device_keypair()
    repository.seed_user(user_id=1, username="operador1", password="1234")
    register_device(client, "operador1", "install-1", public_key_b64)
    repository.activate_device("install-1", user_id=1, assigned_username="operador1")

    challenge_response = request_challenge(client, "operador1", "install-1")
    challenge = challenge_response.json()
    signature = sign_login_payload(
        private_key=private_key,
        challenge_id=challenge["challenge_id"],
        challenge_value=challenge["challenge"],
        installation_id="install-1",
        username="operador1",
        issued_at=challenge["issued_at"],
    )

    login_response = client.post(
        "/auth/login",
        json={
            "username": "operador1",
            "password": "1234",
            "challenge_id": challenge["challenge_id"],
            "installation_id": "install-1",
            "signature": signature,
        },
    )

    assert login_response.status_code == 200
    login_payload = login_response.json()
    decoded = decode_access_token(login_payload["access_token"])
    assert decoded["authorized_device_id"] == login_payload["authorized_device_id"]

    refresh_response = client.post(
        "/auth/refresh",
        json={"refresh_token": login_payload["refresh_token"]},
    )

    assert refresh_response.status_code == 200
    refresh_payload = refresh_response.json()
    assert refresh_payload["refresh_token"] != login_payload["refresh_token"]
    assert refresh_payload["authorized_device_id"] == login_payload["authorized_device_id"]


def test_correct_password_from_other_device_is_rejected():
    client, repository, _ = make_client()
    private_key, public_key_b64 = generate_device_keypair()
    repository.seed_user(user_id=1, username="operador1", password="1234")
    repository.seed_user(user_id=2, username="otro", password="9999")
    register_device(client, "operador1", "install-2", public_key_b64)
    repository.activate_device("install-2", user_id=2, assigned_username="otro")

    challenge_response = request_challenge(client, "operador1", "install-2")

    assert challenge_response.status_code == 400
    assert challenge_response.json()["detail"]["code"] == "DEVICE_ASSIGNED_TO_ANOTHER_USER"


def test_invalid_signature_is_rejected():
    client, repository, _ = make_client()
    private_key, public_key_b64 = generate_device_keypair()
    other_private_key, _ = generate_device_keypair()
    repository.seed_user(user_id=1, username="operador1", password="1234")
    register_device(client, "operador1", "install-1", public_key_b64)
    repository.activate_device("install-1", user_id=1, assigned_username="operador1")

    challenge = request_challenge(client, "operador1", "install-1").json()
    signature = sign_login_payload(
        private_key=other_private_key,
        challenge_id=challenge["challenge_id"],
        challenge_value=challenge["challenge"],
        installation_id="install-1",
        username="operador1",
        issued_at=challenge["issued_at"],
    )

    response = client.post(
        "/auth/login",
        json={
            "username": "operador1",
            "password": "1234",
            "challenge_id": challenge["challenge_id"],
            "installation_id": "install-1",
            "signature": signature,
        },
    )

    assert response.status_code == 400
    assert response.json()["detail"]["code"] == "INVALID_DEVICE_SIGNATURE"


def test_expired_challenge_is_rejected():
    client, repository, store = make_client()
    private_key, public_key_b64 = generate_device_keypair()
    repository.seed_user(user_id=1, username="operador1", password="1234")
    register_device(client, "operador1", "install-1", public_key_b64)
    repository.activate_device("install-1", user_id=1, assigned_username="operador1")

    challenge = request_challenge(client, "operador1", "install-1").json()
    store.expire(challenge["challenge_id"])
    signature = sign_login_payload(
        private_key=private_key,
        challenge_id=challenge["challenge_id"],
        challenge_value=challenge["challenge"],
        installation_id="install-1",
        username="operador1",
        issued_at=challenge["issued_at"],
    )

    response = client.post(
        "/auth/login",
        json={
            "username": "operador1",
            "password": "1234",
            "challenge_id": challenge["challenge_id"],
            "installation_id": "install-1",
            "signature": signature,
        },
    )

    assert response.status_code == 400
    assert response.json()["detail"]["code"] == "CHALLENGE_EXPIRED"


def test_reused_challenge_is_rejected():
    client, repository, _ = make_client()
    private_key, public_key_b64 = generate_device_keypair()
    repository.seed_user(user_id=1, username="operador1", password="1234")
    register_device(client, "operador1", "install-1", public_key_b64)
    repository.activate_device("install-1", user_id=1, assigned_username="operador1")

    challenge = request_challenge(client, "operador1", "install-1").json()
    signature = sign_login_payload(
        private_key=private_key,
        challenge_id=challenge["challenge_id"],
        challenge_value=challenge["challenge"],
        installation_id="install-1",
        username="operador1",
        issued_at=challenge["issued_at"],
    )
    payload = {
        "username": "operador1",
        "password": "1234",
        "challenge_id": challenge["challenge_id"],
        "installation_id": "install-1",
        "signature": signature,
    }

    first = client.post("/auth/login", json=payload)
    second = client.post("/auth/login", json=payload)

    assert first.status_code == 200
    assert second.status_code == 400
    assert second.json()["detail"]["code"] == "CHALLENGE_ALREADY_USED"


def test_blocked_device_cannot_login_or_refresh():
    client, repository, _ = make_client()
    private_key, public_key_b64 = generate_device_keypair()
    repository.seed_user(user_id=1, username="operador1", password="1234")
    register_device(client, "operador1", "install-1", public_key_b64)
    repository.activate_device("install-1", user_id=1, assigned_username="operador1")

    challenge = request_challenge(client, "operador1", "install-1").json()
    signature = sign_login_payload(
        private_key=private_key,
        challenge_id=challenge["challenge_id"],
        challenge_value=challenge["challenge"],
        installation_id="install-1",
        username="operador1",
        issued_at=challenge["issued_at"],
    )
    login_response = client.post(
        "/auth/login",
        json={
            "username": "operador1",
            "password": "1234",
            "challenge_id": challenge["challenge_id"],
            "installation_id": "install-1",
            "signature": signature,
        },
    )
    refresh_token = login_response.json()["refresh_token"]

    repository.block_device("install-1")

    blocked_challenge = request_challenge(client, "operador1", "install-1")
    assert blocked_challenge.status_code == 400
    assert blocked_challenge.json()["detail"]["code"] == "DEVICE_BLOCKED"

    refresh_response = client.post(
        "/auth/refresh",
        json={"refresh_token": refresh_token},
    )
    assert refresh_response.status_code == 403
    assert refresh_response.json()["detail"]["code"] == "DEVICE_BLOCKED"


def test_payload_tampering_invalidates_signature():
    client, repository, _ = make_client()
    private_key, public_key_b64 = generate_device_keypair()
    repository.seed_user(user_id=1, username="operador1", password="1234")
    register_device(client, "operador1", "install-1", public_key_b64)
    repository.activate_device("install-1", user_id=1, assigned_username="operador1")

    challenge = request_challenge(client, "operador1", "install-1").json()
    signature = sign_login_payload(
        private_key=private_key,
        challenge_id=challenge["challenge_id"],
        challenge_value=challenge["challenge"],
        installation_id="install-1",
        username="otro-usuario",
        issued_at=challenge["issued_at"],
    )

    response = client.post(
        "/auth/login",
        json={
            "username": "operador1",
            "password": "1234",
            "challenge_id": challenge["challenge_id"],
            "installation_id": "install-1",
            "signature": signature,
        },
    )

    assert response.status_code == 400
    assert response.json()["detail"]["code"] == "INVALID_DEVICE_SIGNATURE"


def test_reinstall_creates_new_pending_installation():
    client, repository, _ = make_client()
    _, public_key_1 = generate_device_keypair()
    _, public_key_2 = generate_device_keypair()

    first = register_device(client, "operador1", "install-1", public_key_1)
    second = register_device(client, "operador1", "install-2", public_key_2)

    assert first.status_code == 200
    assert second.status_code == 200
    assert repository.devices_by_installation["install-1"]["id"] != repository.devices_by_installation["install-2"]["id"]
    assert repository.devices_by_installation["install-2"]["status"] == "PENDIENTE"


def test_other_installation_key_cannot_impersonate_previous_device():
    client, repository, _ = make_client()
    _, public_key_1 = generate_device_keypair()
    private_key_2, public_key_2 = generate_device_keypair()
    repository.seed_user(user_id=1, username="operador1", password="1234")
    register_device(client, "operador1", "install-1", public_key_1)
    register_device(client, "operador1", "install-2", public_key_2)
    repository.activate_device("install-1", user_id=1, assigned_username="operador1")

    challenge = request_challenge(client, "operador1", "install-1").json()
    signature = sign_login_payload(
        private_key=private_key_2,
        challenge_id=challenge["challenge_id"],
        challenge_value=challenge["challenge"],
        installation_id="install-1",
        username="operador1",
        issued_at=challenge["issued_at"],
    )

    response = client.post(
        "/auth/login",
        json={
            "username": "operador1",
            "password": "1234",
            "challenge_id": challenge["challenge_id"],
            "installation_id": "install-1",
            "signature": signature,
        },
    )

    assert response.status_code == 400
    assert response.json()["detail"]["code"] == "INVALID_DEVICE_SIGNATURE"


def test_concurrent_requests_cannot_consume_same_challenge():
    client, repository, _ = make_client()
    private_key, public_key_b64 = generate_device_keypair()
    repository.seed_user(user_id=1, username="operador1", password="1234")
    register_device(client, "operador1", "install-1", public_key_b64)
    repository.activate_device("install-1", user_id=1, assigned_username="operador1")

    challenge = request_challenge(client, "operador1", "install-1").json()
    signature = sign_login_payload(
        private_key=private_key,
        challenge_id=challenge["challenge_id"],
        challenge_value=challenge["challenge"],
        installation_id="install-1",
        username="operador1",
        issued_at=challenge["issued_at"],
    )
    payload = {
        "username": "operador1",
        "password": "1234",
        "challenge_id": challenge["challenge_id"],
        "installation_id": "install-1",
        "signature": signature,
    }

    backend = client.app.dependency_overrides[get_auth_backend]()

    def do_login():
        app = FastAPI()
        app.include_router(router)
        app.dependency_overrides[get_auth_backend] = lambda: backend
        with TestClient(app) as isolated_client:
            return isolated_client.post("/auth/login", json=payload)

    with ThreadPoolExecutor(max_workers=2) as executor:
        results = list(executor.map(lambda _: do_login(), range(2)))

    statuses = sorted(response.status_code for response in results)
    codes = sorted(
        response.json()["detail"]["code"]
        for response in results
        if response.status_code != 200
    )
    assert statuses == [200, 400]
    assert codes == ["CHALLENGE_ALREADY_USED"]
