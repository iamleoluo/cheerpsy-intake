FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
COPY autoheal.py /autoheal.py
RUN useradd --uid 10002 --no-create-home --shell /usr/sbin/nologin autoheal
USER 10002
CMD ["python", "/autoheal.py"]
