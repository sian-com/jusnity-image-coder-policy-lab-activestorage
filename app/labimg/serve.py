"""Web サーバーの起動口（python -m labimg.serve）。"""
import uvicorn

from . import signing, store


def main() -> None:
    signing.current_key()  # 署名鍵が無ければ起動しない
    store.init()
    uvicorn.run("labimg.web:app", host="0.0.0.0", port=8000, log_level="info")


if __name__ == "__main__":
    main()
