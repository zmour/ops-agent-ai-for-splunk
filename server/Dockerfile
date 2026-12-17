# Ops Agent AI server. Build from the server package folder: docker build -t ops-agent-ai-server .
FROM python:3.12-slim
WORKDIR /opt/opsagent
COPY server/ server/
COPY lib/ lib/
RUN useradd --system --uid 10001 --home /data opsagent && mkdir -p /data && chown opsagent /data
USER opsagent
ENV OPSAGENT_DATA=/data OPSAGENT_PORT=8080 PYTHONUNBUFFERED=1
VOLUME ["/data"]
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8080/healthz').status==200 else 1)"
CMD ["python", "server/opsagent_server.py"]
