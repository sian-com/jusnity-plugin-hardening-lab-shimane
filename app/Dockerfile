FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN groupadd -r appuser && useradd -r -g appuser -s /sbin/nologin appuser

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY main.py common.py ./
COPY plugins ./plugins
COPY templates ./templates

# デプロイ時点の正しい決済画面の基準ハッシュを作り、/app 全体を root 所有・書き込み不可にする
# （アプリは appuser で動くので、アプリのプロセスからはテンプレートも基準ハッシュも書き換えられない）
RUN python3 -c "import hashlib, json, pathlib; p = pathlib.Path('templates/checkout.html'); print(json.dumps({'templates/checkout.html': hashlib.sha256(p.read_bytes()).hexdigest()}))" > integrity_manifest.json \
 && chown -R root:root /app \
 && chmod -R a-w,a+rX /app

USER appuser
EXPOSE 8000
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]
