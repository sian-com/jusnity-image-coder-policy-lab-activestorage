"""教材用の最小の画像アップロード API（非公式・架空データ・脆弱な main ブランチ）。

- 利用者は Bearer トークンで認証し、画像をアップロードする（本文は生のバイト列）。
- アップロードの直後に、画像処理ツールで形式・幅・高さ・コメントを読む（添付の時点の解析）。
- ファイルはローカルディスクに保存し、署名付きの URL（/files/<署名付きの値>）で配る。

この main ブランチには、教材用に次の欠陥を意図的に残している。
  1. 同梱ポリシー（labimg/policy/policy.xml）が PostScript・PDF 系しか拒否していない。
  2. 同梱ポリシーを渡しているのはサムネイルの経路だけで、添付の時点の解析と保守用コマンドには届かない。
  3. 受け付ける画像の形式を絞っておらず、画像処理ツールが中身から選んだ形式で何でも読む。
  4. 入れ替えた署名鍵の旧い鍵を、検証用の予備として残している。
"""
import re

from fastapi import FastAPI, Header, HTTPException, Query, Request
from fastapi.responses import Response

from . import config, imaging, signing, store

SERVICE = "jusnity-image-coder-policy-lab"
SEED = "image-lab-v1"
MAX_BYTES = 2_000_000
FILENAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,79}")

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)


def current_user(authorization: str | None) -> str:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="authentication_required")
    user = config.user_for_token(authorization[len("Bearer "):].strip())
    if user is None:
        raise HTTPException(status_code=401, detail="authentication_required")
    return user


def present(rec: dict) -> dict:
    return {
        "id": rec["id"],
        "filename": rec["filename"],
        "byte_size": rec["byte_size"],
        "analyzed": rec["analyzed"],
        "metadata": rec["metadata"],
        "download_url": f"/files/{signing.sign_blob(rec['storage_key'])}",
    }


def owned_upload(upload_id: int, user: str) -> dict:
    rec = store.get_upload(upload_id)
    if rec is None or rec["owner"] != user:
        raise HTTPException(status_code=404, detail="not_found")
    return rec


@app.get("/ready")
def ready() -> dict:
    store.ping()
    return {"service": SERVICE, "seed": SEED}


@app.post("/api/uploads", status_code=201)
async def create_upload(
    request: Request,
    filename: str = Query(...),
    authorization: str | None = Header(default=None),
) -> dict:
    user = current_user(authorization)
    if not FILENAME_RE.fullmatch(filename):
        raise HTTPException(status_code=400, detail="invalid_filename")
    data = await request.body()
    if not data:
        raise HTTPException(status_code=400, detail="empty_file")
    if len(data) > MAX_BYTES:
        raise HTTPException(status_code=413, detail="file_too_large")
    rec = store.create_upload(user, filename, data)
    # 添付の時点で解析する（変換や明示の解析の呼び出しが無くても動く）
    meta = imaging.analyze_on_attach(store.blob_path(rec))
    rec = store.set_metadata(rec["id"], meta)
    return present(rec)


@app.get("/api/uploads")
def list_uploads(authorization: str | None = Header(default=None)) -> dict:
    user = current_user(authorization)
    return {"uploads": [present(r) for r in store.list_uploads(user)]}


@app.get("/api/uploads/{upload_id}")
def get_upload(upload_id: int, authorization: str | None = Header(default=None)) -> dict:
    user = current_user(authorization)
    return present(owned_upload(upload_id, user))


@app.get("/api/uploads/{upload_id}/variant")
def get_variant(
    upload_id: int,
    size: int = Query(default=64, ge=16, le=256),
    authorization: str | None = Header(default=None),
) -> Response:
    user = current_user(authorization)
    rec = owned_upload(upload_id, user)
    dst = store.VARIANT_DIR / f"{rec['storage_key']}_{size}.png"
    if not imaging.make_variant(store.blob_path(rec), dst, size):
        raise HTTPException(status_code=422, detail="variant_failed")
    return Response(content=dst.read_bytes(), media_type="image/png")


@app.get("/files/{token}")
def download(token: str) -> Response:
    key = signing.verify_blob(token)
    rec = store.get_by_storage_key(key) if key else None
    if rec is None:
        raise HTTPException(status_code=404, detail="not_found")
    return Response(content=store.blob_path(rec).read_bytes(), media_type="application/octet-stream")
