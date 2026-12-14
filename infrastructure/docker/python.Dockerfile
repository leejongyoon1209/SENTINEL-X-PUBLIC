FROM python:3.13-slim
ARG SERVICE
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY apps/${SERVICE}/pyproject.toml ./
COPY apps/${SERVICE}/src ./src
RUN pip install --no-cache-dir .
ENV PYTHONPATH=/app/src
USER 10001
CMD ["python", "-m", "uvicorn", "SERVICE.main:app", "--host", "0.0.0.0", "--port", "8091"]
