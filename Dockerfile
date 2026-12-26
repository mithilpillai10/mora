FROM node:26-alpine@sha256:5f34ae846dc28d3666d2929d94301a3cf79ca946c36f467525ee869dfb171e33 AS frontend-builder

WORKDIR /src/frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci
COPY frontend/ ./
RUN npm run build

FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PYTHONPATH=/app

WORKDIR /app

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system tripwire \
    && useradd --system --gid tripwire --home-dir /app --shell /usr/sbin/nologin tripwire

COPY requirements.txt ./requirements.txt
RUN python -m pip install --no-cache-dir --upgrade pip==25.1.1 \
    && python -m pip install --no-cache-dir -r requirements.txt

COPY tripwire/ ./tripwire/
COPY detect/ ./detect/
COPY api/ ./api/
COPY schemas/ ./schemas/
COPY ml/__init__.py ml/features.py ml/model.joblib ./ml/
COPY sandbox/ ./sandbox/
COPY agent/__init__.py agent/victim.py ./agent/
COPY eval/__init__.py eval/run_eval.py eval/baseline.py eval/metrics.py ./eval/
COPY eval/results_hybrid_v3_40.json eval/results_rules_v3_40.json eval/events_hybrid_final.jsonl eval/events_rules_final.jsonl ./eval/
COPY eval/scenarios/ ./eval/scenarios/
LABEL org.opencontainers.image.title="Mora" \
      org.opencontainers.image.description="Behavior-based security gateway and Workbench for MCP agents" \
      org.opencontainers.image.source="https://github.com/mithilpillai10/mora" \
      org.opencontainers.image.licenses="Apache-2.0"

COPY proxy.py logger.py config.py models.py tools_server.py pyproject.toml LICENSE THIRD_PARTY_NOTICES.md ./
COPY ui/__init__.py ./ui/__init__.py
COPY --from=frontend-builder /src/ui/dist ./ui/dist

RUN mkdir -p /app/logs /app/sandbox /app/.mora/locks \
    && touch /app/sandbox/outbox.jsonl \
    && chmod -R go-w /app \
    && chmod 0700 /app/.mora /app/.mora/locks \
    && chown -R tripwire:tripwire /app/logs /app/sandbox /app/.mora

USER tripwire

EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=2)" || exit 1

CMD ["uvicorn", "api.main:app", "--host", "0.0.0.0", "--port", "8000", "--lifespan", "on"]
