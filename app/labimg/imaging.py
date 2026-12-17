"""画像処理ツール（ImageMagick 7）を子プロセスとして起動する3つの経路。

  経路1 analyze_on_attach()      ：アップロードの直後（添付の時点）に、形式・幅・高さ・コメントを読む
  経路2 make_variant()           ：サムネイル（バリアント）を作る
  経路3 analyze_for_maintenance()：保守用コマンド（python -m labimg.maint reanalyze）で読み直す

同梱ポリシー（labimg/policy/policy.xml）のディレクトリを MAGICK_CONFIGURE_PATH で渡すと、
子プロセスはそのポリシーを読み込む。
"""
import logging
import os
import subprocess
from pathlib import Path

log = logging.getLogger("labimg.imaging")

POLICY_DIR = Path(__file__).resolve().parent / "policy"
IDENTIFY_FORMAT = "%m|%w|%h|%c"
TIMEOUT = 20


def _parse_identify(out: str) -> dict:
    parts = out.split("|", 3)
    if len(parts) < 3:
        return {}
    fmt, width, height = parts[0].strip(), parts[1].strip(), parts[2].strip()
    if not (width.isdigit() and height.isdigit()):
        return {}
    meta = {"format": fmt, "width": int(width), "height": int(height)}
    comment = parts[3].strip() if len(parts) > 3 else ""
    if comment:
        meta["comment"] = comment[:200]
    return meta


def _identify(path: Path, env: dict | None) -> dict:
    # 形式は指定せず、ファイルの中身から画像処理ツールに選ばせる
    cmd = ["identify", "-format", IDENTIFY_FORMAT, f"{path}[0]"]
    try:
        p = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=TIMEOUT)
    except (OSError, subprocess.TimeoutExpired) as exc:
        log.error("Skipping image analysis: %s", exc)
        return {}
    if p.returncode != 0:
        # 解析に失敗しても添付そのものは止めない（記録だけ残して空のメタデータを返す）
        log.error("Skipping image analysis due to an image tool error: %s", p.stderr.strip()[:300])
        return {}
    return _parse_identify(p.stdout)


def analyze_on_attach(path: Path) -> dict:
    """経路1：添付の時点の解析。Web のプロセスの環境をそのまま引き継いで起動する。"""
    return _identify(path, env=None)


def make_variant(src: Path, dst: Path, size: int) -> bool:
    """経路2：サムネイル。この経路だけは同梱ポリシーのディレクトリを渡している。"""
    env = dict(os.environ)
    env["MAGICK_CONFIGURE_PATH"] = str(POLICY_DIR)
    cmd = ["convert", f"{src}[0]", "-thumbnail", f"{size}x{size}", f"PNG:{dst}"]
    try:
        p = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=TIMEOUT)
    except (OSError, subprocess.TimeoutExpired) as exc:
        log.error("Variant failed: %s", exc)
        return False
    if p.returncode != 0:
        log.error("Variant failed: %s", p.stderr.strip()[:300])
        return False
    return dst.exists()


def analyze_for_maintenance(path: Path) -> dict:
    """経路3：保守用の読み直し。余計な環境変数を持ち込まないよう、最小限の環境だけで起動する。"""
    env = {"PATH": "/usr/local/bin:/usr/bin:/bin", "LANG": "C.UTF-8"}
    return _identify(path, env=env)
