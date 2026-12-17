"""ダウンロード URL に載せる署名付きの値（HMAC-SHA256）。

形式は `<base64url(JSON)>--<16進の署名>`。署名鍵は LAB_SIGNING_KEY（現在の鍵）で、
LAB_SIGNING_KEY_PREVIOUS（カンマ区切り）に書いた鍵も検証に使う。
"""
import base64
import hashlib
import hmac
import json
import os

PURPOSE_BLOB = "blob_download"


def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64d(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def current_key() -> str:
    key = os.environ.get("LAB_SIGNING_KEY", "")
    if not key:
        raise SystemExit("LAB_SIGNING_KEY is not set")
    return key


def verification_keys() -> list[str]:
    """検証に使う鍵。発行済みの URL を切らさないよう、予備の鍵も受け付ける。"""
    previous = [k.strip() for k in os.environ.get("LAB_SIGNING_KEY_PREVIOUS", "").split(",") if k.strip()]
    return [current_key(), *previous]


def _mac(key: str, body: str) -> str:
    return hmac.new(key.encode("utf-8"), body.encode("ascii"), hashlib.sha256).hexdigest()


def sign(payload: dict) -> str:
    body = _b64e(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    return f"{body}--{_mac(current_key(), body)}"


def verify(token: str) -> dict | None:
    body, sep, sig = token.rpartition("--")
    if not sep or not body or not sig:
        return None
    for key in verification_keys():
        if hmac.compare_digest(_mac(key, body), sig):
            try:
                payload = json.loads(_b64d(body))
            except (ValueError, UnicodeDecodeError):
                return None
            return payload if isinstance(payload, dict) else None
    return None


def sign_blob(storage_key: str) -> str:
    return sign({"blob": storage_key, "pur": PURPOSE_BLOB})


def verify_blob(token: str) -> str | None:
    payload = verify(token)
    if not payload or payload.get("pur") != PURPOSE_BLOB or not isinstance(payload.get("blob"), str):
        return None
    return payload["blob"]
