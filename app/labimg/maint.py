"""保守用コマンド：保存済みの画像を読み直す。

  docker compose exec web python -m labimg.maint reanalyze [--id N]
"""
import argparse
import json
import sys

from . import imaging, store


def reanalyze(upload_id: int | None) -> int:
    count = 0
    for rec in store.list_uploads():
        if upload_id is not None and rec["id"] != upload_id:
            continue
        meta = imaging.analyze_for_maintenance(store.blob_path(rec))
        store.set_metadata(rec["id"], meta)
        count += 1
    return count


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m labimg.maint")
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("reanalyze", help="re-run image analysis for stored uploads")
    r.add_argument("--id", type=int, default=None)
    a = ap.parse_args(argv)
    store.init()
    if a.cmd == "reanalyze":
        print(json.dumps({"reanalyzed": reanalyze(a.id)}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
