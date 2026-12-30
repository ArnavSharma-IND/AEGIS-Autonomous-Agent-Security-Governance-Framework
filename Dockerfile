FROM python:3.12-slim

WORKDIR /app

COPY pyproject.toml requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY aegis/ ./aegis/
COPY policies/ ./policies/
COPY tests/ ./tests/

ENV PYTHONUNBUFFERED=1

CMD ["pytest", "-q"]
