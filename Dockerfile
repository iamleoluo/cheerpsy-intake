FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
RUN mkdir -p /data
ENV INTAKE_DATABASE_URL=sqlite:////data/intake.db
EXPOSE 8100
# 單一 worker：頻率限制為行程內記憶體
CMD ["uvicorn", "app.main:app_factory", "--factory", "--host", "0.0.0.0", "--port", "8100", "--proxy-headers"]
