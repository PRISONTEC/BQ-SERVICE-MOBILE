import base64

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec


def build_login_signature_payload(
    *,
    challenge_id: str,
    challenge_value: str,
    installation_id: str,
    username: str,
    issued_at: int,
    action: str = "LOGIN",
) -> bytes:
    fields = [
        ("action", action),
        ("challenge_id", challenge_id),
        ("challenge_value", challenge_value),
        ("installation_id", installation_id),
        ("username", username),
        ("issued_at", str(issued_at)),
    ]

    payload = "".join(
        f"{name}:{len(value.encode('utf-8'))}:{value}\n"
        for name, value in fields
    )
    return payload.encode("utf-8")


def verify_device_signature(
    *,
    public_key_b64: str,
    payload: bytes,
    signature_b64: str,
) -> bool:
    try:
        public_key_der = base64.b64decode(public_key_b64, validate=True)
        signature = base64.b64decode(signature_b64, validate=True)
        public_key = serialization.load_der_public_key(public_key_der)

        if not isinstance(public_key, ec.EllipticCurvePublicKey):
            return False

        public_key.verify(signature, payload, ec.ECDSA(hashes.SHA256()))
        return True
    except (ValueError, TypeError, InvalidSignature):
        return False
