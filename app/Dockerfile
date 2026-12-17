FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    LAB_DATA_DIR=/data

# 画像処理ツール（ImageMagick 7）。システムのポリシー（/etc/ImageMagick-7/policy.xml）は
# ディストリビューションの既定のまま使う。
RUN apt-get update \
    && apt-get install -y --no-install-recommends imagemagick \
    && rm -rf /var/lib/apt/lists/*

RUN groupadd -r appuser && useradd -r -g appuser -s /sbin/nologin appuser \
    && mkdir -p /data && chown appuser:appuser /data

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY labimg ./labimg

USER appuser
EXPOSE 8000
CMD ["python", "-m", "labimg.serve"]
