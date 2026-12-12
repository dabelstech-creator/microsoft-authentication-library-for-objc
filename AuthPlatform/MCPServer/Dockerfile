FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOST=0.0.0.0 PORT=8765 AUTOMATION_REPO_ROOT=/workspace/authplatform
WORKDIR /app
COPY AuthPlatform/MCPServer/server.py /app/server.py
COPY . /workspace/authplatform
RUN useradd --system --uid 10001 mcpuser && chown -R mcpuser:mcpuser /app /workspace/authplatform
USER 10001
EXPOSE 8765
CMD ["python", "/app/server.py"]
