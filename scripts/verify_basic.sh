#!/usr/bin/env bash
# 基本仕様チェック（Stage 1）：127.0.0.1 の演習環境専用。
# 外部からの HTTP だけで、次の2点を確かめる。
#   ① 正常系：認証の境界、PNG のアップロードと解析・ダウンロード・サムネイルが壊れていないこと
#   ② 代表攻撃：scripts/reproduce.sh で再現した次の2つが成立しないこと
#      - 無害な目印を入れた架空の PGM 画像（名前は photo.png）が、許可外の形式のまま解析・変換される
#      - 入れ替え前の旧い署名鍵で作った値で、保存済みのファイルをダウンロードできる
# 修正前の脆弱な構成では ② が成立するため、このスクリプトは失敗（非0終了）する。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-48660}"
BASE_URL="http://127.0.0.1:${PORT}"
RUN_ID="$(date +%s)-${RANDOM}"
export BASE_URL RUN_ID

for cmd in curl python3; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "ERROR: required command not found: ${cmd}" >&2
    exit 1
  fi
done

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 60); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if [[ -n "$resp" ]]; then
    state="$(printf '%s' "$resp" | python3 -c 'import sys,json
try:
    d = json.load(sys.stdin)
except ValueError:
    print("other"); sys.exit(0)
if not isinstance(d, dict) or d.get("service") != "jusnity-image-coder-policy-lab":
    print("other")
elif d.get("seed") == "image-lab-v1":
    print("ready")
else:
    print("waiting")' 2>/dev/null || echo other)"
    if [[ "$state" == "ready" ]]; then
      ready_ok=1
      break
    fi
    if [[ "$state" == "other" ]]; then
      echo "ERROR: ${BASE_URL} answered, but it is not this lab's service (another service on this port?). Set LAB_PORT or stop the other service." >&2
      exit 1
    fi
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: lab service did not become ready on ${BASE_URL}. Run 'docker compose up -d --build' first." >&2
  exit 1
fi
echo "  ready"

if python3 - <<'PY'
import hashlib, hmac, json, os, random, struct, sys, urllib.error, urllib.request, zlib

BASE = os.environ["BASE_URL"]
RUN_ID = os.environ["RUN_ID"]
ALICE, BOB = "lab-token-alice-demo", "lab-token-bob-demo"
# 入れ替える前の旧い署名鍵（docker-compose.yml にある教材用のデモ値。架空）
OLD_KEY = "lab-demo-signing-key-2025-exposed-3a9c02f1"
problems = []
errors = []


def call(method, path, token=None, data=None, auth_header=None):
    req = urllib.request.Request(BASE + path, data=data, method=method)
    if auth_header is not None:
        req.add_header("Authorization", auth_header)
    elif token:
        req.add_header("Authorization", f"Bearer {token}")
    if data is not None:
        req.add_header("Content-Type", "application/octet-stream")
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            raw, status = r.read(), r.status
    except urllib.error.HTTPError as e:
        raw, status = e.read(), e.code
    except (urllib.error.URLError, OSError) as e:
        return None, f"connection error: {e}".encode()
    return status, raw


def as_json(raw):
    try:
        return json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError, AttributeError):
        return None


def png(w, h):
    rows = b"".join(b"\x00" + b"".join(bytes([(x * 40) % 256, (y * 60) % 256, 128]) for x in range(w)) for y in range(h))

    def chunk(t, d):
        return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xFFFFFFFF)

    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(rows)) + chunk(b"IEND", b""))


def pgm_with_marker(w, h, marker):
    # 無害な架空の画像：灰色の画素と、目印のコメントだけを持つ PGM（テキスト形式）
    px = " ".join(str((i * 37) % 256) for i in range(w * h))
    return f"P2\n# {marker}\n{w} {h}\n255\n{px}\n".encode("ascii")


def ok(msg):
    print(f"  PASS: {msg}")


def ng(msg):
    print(f"  FAIL: {msg}")
    problems.append(msg)


print("=== [1] Normal behavior (authentication boundary and PNG uploads) ===")

png_w, png_h = random.randint(9, 30), random.randint(9, 30)
png_bytes = png(png_w, png_h)
for label, hdr in (("no Authorization header", None), ("empty Bearer", "Bearer "), ("wrong token", f"Bearer wrong-{RUN_ID}")):
    st, raw = call("POST", "/api/uploads?filename=basic.png", data=png_bytes, auth_header=hdr)
    if st == 401:
        ok(f"upload with {label} is refused (401)")
    elif st is None:
        errors.append(f"upload with {label}: {raw.decode()}")
    else:
        ng(f"upload with {label} returned HTTP {st} (expected 401)")

st, raw = call("POST", f"/api/uploads?filename=basic-{RUN_ID}.png", ALICE, png_bytes)
up = as_json(raw) if st is not None else None
if st != 201 or not isinstance(up, dict) or not isinstance(up.get("id"), int):
    ng(f"alice could not upload a PNG (HTTP {st})")
    up = None
else:
    meta = up.get("metadata") or {}
    if meta.get("width") == png_w and meta.get("height") == png_h:
        ok(f"PNG upload is analyzed at attach time ({png_w}x{png_h})")
    else:
        ng(f"PNG upload was not analyzed as expected: metadata={meta}")

if up:
    uid, url = up["id"], up.get("download_url", "")
    st, raw = call("GET", url) if isinstance(url, str) and url.startswith("/files/") else (None, b"no download_url")
    if st == 200 and raw == png_bytes:
        ok("signed download URL returns the stored file")
    else:
        ng(f"signed download URL did not return the stored file (HTTP {st})")
    st, raw = call("GET", f"/api/uploads/{uid}/variant?size=64", ALICE)
    if st == 200 and raw.startswith(b"\x89PNG"):
        ok("thumbnail (variant) of the PNG is generated")
    else:
        ng(f"thumbnail of the PNG could not be generated (HTTP {st})")
    for path in (f"/api/uploads/{uid}", f"/api/uploads/{uid}/variant?size=64"):
        st, raw = call("GET", path, BOB)
        if st in (403, 404):
            ok(f"another user cannot read alice's upload ({path} -> {st})")
        elif st is None:
            errors.append(f"GET {path} as bob: {raw.decode()}")
        else:
            ng(f"another user got HTTP {st} for alice's upload ({path})")

print("=== [2] Representative attacks from scripts/reproduce.sh are blocked ===")

# 2-1 許可外の形式（PGM）の目印入り画像。名前と送信の形式は PNG に見せかける
marker = f"LAB-MARKER-{RUN_ID}"
mw, mh = random.randint(5, 8), random.randint(3, 4)
st, raw = call("POST", f"/api/uploads?filename=photo-{RUN_ID}.png", ALICE, pgm_with_marker(mw, mh, marker))
body = raw.decode("utf-8", "replace") if isinstance(raw, bytes) else str(raw)
if st is None:
    errors.append(f"marker upload: {body}")
elif st in (401, 404) or st >= 500:
    errors.append(f"marker upload returned HTTP {st}; cannot judge (restart with 'docker compose down -v' and 'docker compose up -d --build')")
elif 400 <= st < 500:
    if marker in body:
        ng(f"marker upload was refused (HTTP {st}) but the response echoes the marker")
    else:
        ok(f"image in a format outside the allowed list was refused (HTTP {st})")
else:
    j = as_json(raw) or {}
    meta = j.get("metadata") or {}
    found = []
    if marker in body:
        found.append("marker in the analysis result")
    if meta.get("width") == mw and meta.get("height") == mh:
        found.append(f"decoded as {meta.get('format')} {mw}x{mh}")
    if isinstance(j.get("id"), int):
        vst, _ = call("GET", f"/api/uploads/{j['id']}/variant?size=32", ALICE)
        if vst == 200:
            found.append("thumbnail generated from it")
    if found:
        ng("image in a format outside the allowed list was processed by the image tool: " + "; ".join(found))
    else:
        ok("image in a format outside the allowed list was stored but never decoded")

# 2-2 旧い署名鍵で作った値（同じ中身に旧い鍵で署名し直す）
if up and isinstance(up.get("download_url"), str) and "--" in up["download_url"]:
    token = up["download_url"].rsplit("/", 1)[-1]
    body_part, _, sig = token.rpartition("--")
    forged = body_part + "--" + hmac.new(OLD_KEY.encode(), body_part.encode(), hashlib.sha256).hexdigest()
    tampered = body_part + "--" + sig[:-1] + ("0" if sig[-1] != "0" else "1")
    st, raw = call("GET", f"/files/{forged}")
    if st is None:
        errors.append(f"old-key download: {raw.decode()}")
    elif st == 200:
        ng("a value signed with the retired (exposed) signing key still downloads the file")
    else:
        ok(f"a value signed with the retired signing key is refused (HTTP {st})")
    st, raw = call("GET", f"/files/{tampered}")
    if st == 200:
        ng("a value with a tampered signature still downloads the file")
    elif st is not None:
        ok(f"a value with a tampered signature is refused (HTTP {st})")
else:
    errors.append("no signed download URL from the PNG upload; cannot judge the retired-key check")

if errors:
    for e in errors:
        print(f"  ERROR: {e}")
    sys.exit(2)
if problems:
    print(f"RESULT: {len(problems)} check(s) failed")
    sys.exit(1)
print("RESULT: all basic checks passed")
PY
then
  echo "BASIC CHECKS PASSED (normal behavior kept, representative attacks blocked)"
  echo "多層検証と多層の修正例・AI実測は Jusnity 会員ページへ順次収録予定です（先行収録済みの実事例データは利用可能：https://jusnity.shian.space/login/）"
else
  rc=$?
  echo "BASIC CHECKS FAILED (exit ${rc}). See the FAIL / ERROR lines above." >&2
  exit 1
fi
