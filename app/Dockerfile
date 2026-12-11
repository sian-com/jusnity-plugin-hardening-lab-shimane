FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY main.py common.py ./
COPY plugins ./plugins
COPY templates ./templates

# 教材上の脆弱な点：アプリは root で動き、決済画面のテンプレートも書き換えられる
EXPOSE 8000
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]
