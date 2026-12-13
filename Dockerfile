FROM python:3.11-slim

WORKDIR /app

COPY pyproject.toml README.md ./
COPY cfr84_gate ./cfr84_gate
COPY fixtures ./fixtures
COPY alembic.ini ./
COPY alembic ./alembic
COPY requirements.lock ./

RUN python -m pip install --no-cache-dir --require-hashes -r requirements.lock \
    && python -m pip install --no-cache-dir --no-deps . \
    && python -m pip check

EXPOSE 8000

ENV PORT=8000
CMD ["sh", "-c", "uvicorn cfr84_gate.api:app --no-access-log --host 0.0.0.0 --port ${PORT}"]
