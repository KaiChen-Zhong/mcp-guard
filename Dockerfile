FROM python:3.11-slim
WORKDIR /app
COPY pyproject.toml README.md ./
COPY src/mcpguard ./src/mcpguard
RUN pip install --no-cache-dir .
USER nobody
ENTRYPOINT ["mcpguard"]
