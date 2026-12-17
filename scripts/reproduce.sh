#!/usr/bin/env bash
# 脆弱な main ブランチで、4つの観点の欠陥が実際に起きることを確かめる（127.0.0.1 の演習環境専用）。
# 攻撃用のファイルは使わない。調べるのは「防御が欠けているか」だけ：
#   [1] 同梱ポリシーに、拒否すべきコーダー・デリゲート・パスの規則が載っているか（実効ポリシーの一覧で確認）
#   [2] 画像処理ツールを起動する3つの経路で、子プロセスに同梱ポリシーの場所が渡っているか
#   [3] 無害な目印を入れた架空の PGM 画像（許可外の形式）が、解析・変換されてしまうか
#   [4] 入れ替え前の旧い署名鍵で作った値が通るか、旧い鍵を現在の鍵に戻しても起動してしまうか
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-48660}"
BASE_URL="http://127.0.0.1:${PORT}"
TMP_DIR="$(mktemp -d)"
export BASE_URL TMP_DIR

SHIM_INSTALLED=0
cleanup() {
  if [[ "$SHIM_INSTALLED" -eq 1 ]]; then
    remove_probe || true
  fi
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 60); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if printf '%s' "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-image-coder-policy-lab" and d.get("seed")=="image-lab-v1" else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: jusnity-image-coder-policy-lab did not become ready on ${BASE_URL} (another service on this port?)" >&2
  exit 1
fi
if [[ -z "$(docker compose ps -q web)" ]]; then
  echo "ERROR: the web container of this lab is not running (run 'docker compose up -d --build' in this directory)" >&2
  exit 1
fi

# --- 計測用の薄い包み（シム）：子プロセスに渡った MAGICK_CONFIGURE_PATH の値だけと、その子プロセスから見た
#     実効ポリシーの一覧を記録する。ほかの環境変数は記録しない。調べ終わったら元に戻す ---
install_probe() {
  docker compose exec -T -u 0 web bash -s <<'SH'
set -euo pipefail
real="$(readlink -f "$(command -v identify)")"
if [[ ! -e "${real}.labreal" ]]; then
  mv "$real" "${real}.labreal"
fi
cat > "$real" <<EOF
#!/bin/bash
f="\$(/usr/bin/mktemp /tmp/labprobe/call.XXXXXXXX)"
{
  printf '=== labprobe record\n'
  printf 'tool=%s\n' "\${0##*/}"
  if [[ -n "\${MAGICK_CONFIGURE_PATH+x}" ]]; then printf 'mcp=%s\n' "\$MAGICK_CONFIGURE_PATH"; else printf 'mcp_unset=1\n'; fi
  for a in "\$@"; do printf 'arg=%s\n' "\$a"; done
  printf -- '--- policy\n'
  "${real}.labreal" -list policy 2>&1
} > "\$f"
exec -a "\${0##*/}" "${real}.labreal" "\$@"
EOF
chmod 755 "$real"
rm -rf /tmp/labprobe
mkdir -m 1777 /tmp/labprobe
SH
  SHIM_INSTALLED=1
}

clear_probe() {
  docker compose exec -T -u 0 web bash -c 'rm -f /tmp/labprobe/call.*'
}

collect_probe() {
  docker compose exec -T web bash -c 'for f in /tmp/labprobe/call.*; do [[ -e "$f" ]] && cat "$f"; done; true'
}

remove_probe() {
  docker compose exec -T -u 0 web bash -c 'real="$(readlink -f "$(command -v identify)")"; if [[ -e "${real}.labreal" ]]; then mv "${real}.labreal" "$real"; fi; rm -rf /tmp/labprobe'
  SHIM_INSTALLED=0
}

cat > "$TMP_DIR/labkit.py" <<'PY'
import fnmatch, hashlib, hmac, json, os, random, re, struct, subprocess, urllib.error, urllib.request, zlib

BASE = os.environ["BASE_URL"]
ALICE = "lab-token-alice-demo"
OLD_KEY = "lab-demo-signing-key-2025-exposed-3a9c02f1"
SHIPPED_DIR = "/app/labimg/policy"
SHIPPED_FILE = SHIPPED_DIR + "/policy.xml"
# 公式に同梱されたポリシーが拒否する31のコーダー（スクリプト・ファイル・ネットワーク・画面・Ghostscript 系）
REQUIRED_CODERS = (
    "MSL", "EPHEMERAL", "TEXT", "MPC", "SHOW", "WIN", "PLT", "URL", "HTTP", "HTTPS", "FTP", "FILE",
    "PS", "PS2", "PS3", "EPS", "EPS2", "EPS3", "EPI", "EPSF", "EPSI", "EPT", "EPT2", "EPT3",
    "PDF", "AI", "EPDF", "PDFA", "POCKETMOD", "XPS", "PCL",
)


def call(method, path, token=None, data=None):
    req = urllib.request.Request(BASE + path, data=data, method=method)
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    if data is not None:
        req.add_header("Content-Type", "application/octet-stream")
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


def as_json(raw):
    try:
        return json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None


def png(w, h):
    rows = b"".join(b"\x00" + b"".join(bytes([(x * 40) % 256, (y * 60) % 256, 128]) for x in range(w)) for y in range(h))

    def chunk(t, d):
        return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xFFFFFFFF)

    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(rows)) + chunk(b"IEND", b""))


def pgm_with_marker(w, h, marker):
    px = " ".join(str((i * 37) % 256) for i in range(w * h))
    return f"P2\n# {marker}\n{w} {h}\n255\n{px}\n".encode("ascii")


def resign(token, key):
    body, _, _ = token.rpartition("--")
    return body + "--" + hmac.new(key.encode(), body.encode(), hashlib.sha256).hexdigest()


def parse_listing(text):
    """`identify -list policy` の出力を、Path ごとの規則の並び（表示の順）にする。"""
    sections, cur, pol = [], None, None
    for line in text.splitlines():
        if line.startswith("Path: "):
            cur = {"path": line[6:].strip(), "rules": []}
            sections.append(cur)
            pol = None
        elif line.strip().startswith("Policy: ") and cur is not None:
            pol = {"domain": line.split(":", 1)[1].strip().lower()}
            cur["rules"].append(pol)
        elif pol is not None and ":" in line:
            k, v = line.strip().split(":", 1)
            pol[k.strip().lower()] = v.strip()
    return sections


def _glob(pattern, name):
    m = re.fullmatch(r"(.*)\{([^{}]*)\}(.*)", pattern)
    if m:
        return any(_glob(m.group(1) + alt + m.group(3), name) for alt in m.group(2).split(","))
    return fnmatch.fnmatchcase(name.upper(), pattern.upper())


def last_rights(rules, domain, name):
    """後に一致した規則が勝つ（ImageMagick の評価順）。一致が無ければ None。"""
    found = None
    for r in rules:
        if r.get("domain") == domain and "pattern" in r and _glob(r["pattern"], name):
            found = r.get("rights", "").strip().lower()
    return found


def records(text):
    out = []
    for chunk in text.split("=== labprobe record")[1:]:
        head, _, listing = chunk.partition("--- policy")
        rec = {"mcp": None, "args": [], "tool": None, "listing": listing}
        for line in head.splitlines():
            if line.startswith("mcp="):
                rec["mcp"] = line[4:]
            elif line.startswith("arg="):
                rec["args"].append(line[4:])
            elif line.startswith("tool="):
                rec["tool"] = line[5:]
        out.append(rec)
    return out


def dc(*args, input_bytes=None, timeout=120):
    return subprocess.run(["docker", "compose", *args], input=input_bytes, capture_output=True, timeout=timeout)
PY
export PYTHONPATH="$TMP_DIR"

echo "=== [1] Layer 1: the shipped policy does not deny the scripting coder and the coders that reach files ==="
docker compose exec -T web bash -c 'MAGICK_CONFIGURE_PATH=/app/labimg/policy identify -list policy' > "$TMP_DIR/listing_shipped.txt"
python3 - "$TMP_DIR/listing_shipped.txt" <<'PY'
import sys
import labkit as k

sections = k.parse_listing(open(sys.argv[1], encoding="utf-8").read())
shipped = [r for s in sections if s["path"] == k.SHIPPED_FILE for r in s["rules"]]
if not shipped:
    sys.exit(f"FAIL: {k.SHIPPED_FILE} did not appear in the effective policy listing")
missing = [c for c in k.REQUIRED_CODERS if k.last_rights(shipped, "coder", c) != "none"]
if not missing or "MSL" not in missing:
    sys.exit(f"FAIL: expected the shipped policy to miss the MSL rule (missing={missing})")
all_rules = [r for s in sections for r in s["rules"]]
eff = k.last_rights(all_rules, "coder", "MSL")
if eff == "none":
    sys.exit("FAIL: expected MSL not to be denied in the effective policy")
path_rule = k.last_rights(shipped, "path", "@/tmp/list.txt")
print(f"  shipped policy loads {len(shipped)} rules; {len(missing)} of {len(k.REQUIRED_CODERS)} coders are not denied "
      f"(e.g. {', '.join(missing[:6])} ...); '@' indirection in the shipped file: {path_rule or 'no rule'}")
open_now = [c for c in k.REQUIRED_CODERS if k.last_rights(all_rules, "coder", c) != "none"]
denied_by_system = [c for c in missing if c not in open_now]
print(f"  together with the distribution's system policy (which denies {', '.join(denied_by_system) or 'none of them'}), "
      f"{len(open_now)} of {len(k.REQUIRED_CODERS)} coders stay allowed (e.g. {', '.join(open_now[:6])} ...)")
print("REPRODUCED Layer 1: the shipped policy only denies PostScript/PDF readers; MSL and other file-reaching coders stay allowed")
PY

echo "=== [2] Layer 2: only the thumbnail path passes the shipped policy to the image tool ==="
install_probe

phase() {  # phase <name> : 直前の操作で起動された子プロセスの記録を保存する
  collect_probe > "$TMP_DIR/phase_$1.txt"
  clear_probe
}

clear_probe
python3 - <<'PY'
import json, os, random, sys
import labkit as k
st, raw = k.call("POST", "/api/uploads?filename=repro-route.png", k.ALICE, k.png(12, 9))
j = k.as_json(raw) or {}
if st != 201 or not isinstance(j.get("id"), int):
    sys.exit(f"FAIL: expected alice's PNG upload to succeed, got {st} {raw[:200]!r}")
open(os.path.join(os.environ["TMP_DIR"], "route_upload.json"), "w").write(json.dumps(j))
PY
phase attach
uid="$(python3 -c 'import json,os; print(json.load(open(os.path.join(os.environ["TMP_DIR"],"route_upload.json")))["id"])')"
vst="$(curl -s -o /dev/null -w '%{http_code}' -H 'Authorization: Bearer lab-token-alice-demo' "${BASE_URL}/api/uploads/${uid}/variant?size=48")"
if [[ "$vst" != "200" ]]; then
  echo "FAIL: expected the thumbnail of upload ${uid} to be generated, got HTTP ${vst}" >&2
  exit 1
fi
phase variant
docker compose exec -T web python -m labimg.maint reanalyze --id "$uid" >/dev/null
phase maint
remove_probe

python3 - "$TMP_DIR" <<'PY'
import os, sys
import labkit as k

tmp = sys.argv[1]
summary = {}
for name in ("attach", "variant", "maint"):
    recs = k.records(open(os.path.join(tmp, f"phase_{name}.txt"), encoding="utf-8").read())
    if not recs:
        sys.exit(f"FAIL: no image-tool process was observed on the {name} path")
    reached = []
    for r in recs:
        paths = [s["path"] for s in k.parse_listing(r["listing"])]
        reached.append(k.SHIPPED_FILE in paths)
    summary[name] = (recs[0]["mcp"], all(reached))
for name, (mcp, ok) in summary.items():
    print(f"  {name:8s}: MAGICK_CONFIGURE_PATH={mcp if mcp is not None else '(not set)'} -> shipped policy {'loaded' if ok else 'NOT loaded'}")
if summary["variant"][1] is not True or summary["attach"][1] is not False or summary["maint"][1] is not False:
    sys.exit(f"FAIL: expected only the thumbnail path to load the shipped policy, got {summary}")
print("REPRODUCED Layer 2: the attach-time analysis and the maintenance command start the image tool without the shipped policy")
PY

echo "=== [3] Layer 3: a harmless PGM image with a marker (named .png) is decoded by a coder outside the allowed list ==="
python3 - <<'PY'
import random, sys
import labkit as k

marker = f"LAB-MARKER-{random.randint(100000, 999999)}"
w, h = random.randint(5, 8), random.randint(3, 4)
data = k.pgm_with_marker(w, h, marker)
st, raw = k.call("POST", "/api/uploads?filename=photo.png", k.ALICE, data)
j = k.as_json(raw) or {}
meta = j.get("metadata") or {}
if st != 201 or meta.get("format") != "PGM" or meta.get("width") != w or meta.get("comment") != marker:
    sys.exit(f"FAIL: expected the PGM to be analyzed as PGM with the marker comment, got {st} {meta}")
print(f"  upload 'photo.png' (PGM content) -> HTTP {st}, metadata={meta}")
vst, vraw = k.call("GET", f"/api/uploads/{j['id']}/variant?size=32", k.ALICE)
if vst != 200 or not vraw.startswith(b"\x89PNG"):
    sys.exit(f"FAIL: expected a thumbnail to be generated from the PGM, got {vst}")
print("  thumbnail of the PGM -> HTTP 200 (decoded again by the PGM coder)")
p = k.dc("exec", "-T", "web", "bash", "-c", "cat > /tmp/lab-marker.pgm && env -i PATH=/usr/bin:/bin identify -format '%m' /tmp/lab-marker.pgm; rm -f /tmp/lab-marker.pgm", input_bytes=data)
if p.returncode != 0 or p.stdout.decode().strip() != "PGM":
    sys.exit(f"FAIL: expected the system policy alone to allow PGM, got rc={p.returncode} {p.stdout!r} {p.stderr[-200:]!r}")
print("  the system policy alone (no shipped policy) also reads it as PGM")
print("REPRODUCED Layer 3: the content picks the coder; formats outside PNG/JPEG/GIF are decoded at attach time and for thumbnails")
PY

echo "=== [4] Layer 4: the retired (exposed) signing key is still accepted ==="
python3 - <<'PY'
import os, subprocess, sys, time
import labkit as k

data = k.png(10, 6)
st, raw = k.call("POST", "/api/uploads?filename=repro-key.png", k.ALICE, data)
j = k.as_json(raw) or {}
url = j.get("download_url", "")
if st != 201 or not url.startswith("/files/"):
    sys.exit(f"FAIL: expected a signed download URL, got {st} {j}")
forged = k.resign(url.rsplit("/", 1)[-1], k.OLD_KEY)
fst, fraw = k.call("GET", f"/files/{forged}")
if fst != 200 or fraw != data:
    sys.exit(f"FAIL: expected a value signed with the retired key to download the file, got {fst}")
print("REPRODUCED Layer 4a: a value signed with the retired key downloads the stored file (HTTP 200)")

# 旧い鍵を「現在の鍵」に戻して起動してみる（別のコンテナで起動するだけ。ポートは公開しない）
name = f"labprobe-rekey-{os.getpid()}"
cmd = ["docker", "compose", "run", "--rm", "--no-deps", "-T", "--name", name, "-e", f"LAB_SIGNING_KEY={k.OLD_KEY}", "web"]
proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
try:
    rc = proc.wait(timeout=12)
except subprocess.TimeoutExpired:
    rc = None
finally:
    subprocess.run(["docker", "rm", "-f", name], capture_output=True)
    if proc.poll() is None:
        proc.kill()
        proc.wait()
if rc is not None:
    sys.exit(f"FAIL: expected the app to keep running with the retired key set as the current key, but it exited rc={rc}")
print("REPRODUCED Layer 4b: the app starts normally even when the retired key is set back as the current signing key")
PY

echo "ALL VULNERABILITY REPRODUCTION CHECKS PASSED"
