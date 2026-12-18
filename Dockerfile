FROM python:3.12-alpine
WORKDIR /app
COPY app.py /app/app.py
ENV PYTHONUNBUFFERED=1 \
    HG_DB=/data/codes.db \
    HG_HOST=0.0.0.0 \
    HG_PORT=8787
RUN mkdir -p /data
VOLUME ["/data"]
EXPOSE 8787
HEALTHCHECK --interval=30s --timeout=3s --retries=3 \
  CMD python -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:8787/healthz',timeout=2)"
CMD ["python", "app.py"]
