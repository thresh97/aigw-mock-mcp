# Mock MCP servers as a container. Stdlib only, no pip install.
# docker build -t aigw-mock-mcp . && docker run --rm -p 8080:8080 -e MCP_SERVERS='[{"name":"echo","path":"/echo/mcp","tools":["echo"]}]' aigw-mock-mcp
FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 PORT=8080
WORKDIR /app
COPY --chmod=644 mockmcp/ ./mockmcp/
RUN chmod 755 mockmcp mockmcp/tools
USER 65534:65534
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s CMD ["python3", "-c", "import os, urllib.request; urllib.request.urlopen(f\"http://127.0.0.1:{os.environ['PORT']}/healthz\", timeout=2)"]
CMD ["python3", "-m", "mockmcp.server"]
