FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    REAUTH_DATA_DIR=/data

WORKDIR /app

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app
COPY web ./web
COPY cli.py ./

RUN mkdir -p /data && useradd -m -u 10001 reauth && chown -R reauth /data /app
USER reauth

EXPOSE 8899
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8899", "--proxy-headers", "--forwarded-allow-ips", "*"]
