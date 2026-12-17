"""環境変数から読む設定（教材用のデモ値だけを扱う）。"""
import hmac
import json
import os
from pathlib import Path

DATA_DIR = Path(os.environ.get("LAB_DATA_DIR", "/data"))


def users_by_token() -> dict[str, str]:
    raw = os.environ.get("LAB_USERS", "{}")
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise SystemExit("LAB_USERS must be a JSON object of token -> user name")
    return {str(k): str(v) for k, v in data.items() if str(k).strip()}


def user_for_token(token: str) -> str | None:
    """Bearer トークンから利用者名を引く。空のトークンは誰にも当たらない。"""
    if not token:
        return None
    found = None
    for known, user in users_by_token().items():
        if hmac.compare_digest(known.encode("utf-8"), token.encode("utf-8")):
            found = user
    return found
