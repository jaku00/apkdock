FROM python:3.15-alpine
LABEL org.opencontainers.image.title="apkdock" \
      org.opencontainers.image.description="Self-hosted update server for your own Android apps" \
      org.opencontainers.image.source="https://github.com/jaku00/apkdock" \
      org.opencontainers.image.licenses="MIT"
ENV PYTHONUNBUFFERED=1 DATA_DIR=/data PORT=8080
WORKDIR /app
COPY apkdock ./apkdock
VOLUME /data
EXPOSE 8080
HEALTHCHECK --interval=60s --timeout=5s CMD python -c "import os,urllib.request;urllib.request.urlopen('http://127.0.0.1:%s/healthz'%os.environ['PORT'],timeout=4)"
CMD ["python", "-m", "apkdock"]
