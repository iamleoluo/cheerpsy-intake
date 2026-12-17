FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
WORKDIR /app
COPY requirements.txt .
RUN pip install -r requirements.txt
COPY app ./app
COPY cli.py ./
# 非 root；資料只寫到 /data（named volume），其餘檔案系統可唯讀
RUN useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin intake \
    && mkdir -p /data && chown 10001:10001 /data
USER 10001
EXPOSE 8100
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s CMD \
  python -c "import urllib.request,os;urllib.request.urlopen('http://127.0.0.1:8100'+os.environ.get('INTAKE_BASE_PATH','')+'/healthz',timeout=4)"
# 單一 worker（頻率限制為行程內記憶體、備份排程為單一執行緒）；關閉 access log（搜尋字串會出現在 URL）
CMD ["sh", "-c", "umask 077 && exec uvicorn app.main:app_factory --factory --host 0.0.0.0 --port 8100 --no-access-log --no-server-header"]
