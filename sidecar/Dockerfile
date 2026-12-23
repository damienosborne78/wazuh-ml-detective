# Wazuh ML sidecar — external anomaly detector (read-only telemetry, sparse DeepInfra)
# Lean, CPU-only, stdlib-only (no torch/numpy build burden). Drop-in swap to a
# transformer tier later is a code swap, not an image rebuild of the whole stack.
FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    DEBIAN_FRONTEND=noninteractive

WORKDIR /app

# Non-root runtime user (least privilege: the process must not be root)
RUN groupadd --system mlsc && useradd --system --gid mlsc --no-create-home mlsc \
    && mkdir -p /data/cursor /data/cache /data/logged \
    && chown -R mlsc:mlsc /data

# Copy code only (keep image lean); we need no 3rd-party deps (stdlib pipelines).
COPY --chown=mlsc:mlsc bearer.py normalize.py tier0.py fanout.py tier1.py tier2.py tier3.py corr.py alert_writer.py status_reporter.py signals.py run.py requirements.txt ./

USER mlsc

# Archives are mounted read-only at /var/ossec/logs; run as the orchestrator.
ENV ARCHIVE_DIR=/var/ossec/logs/archives \
    CURSOR_DIR=/data/cursor \
    SQLITE_DB=/data/cache/anomaly_cache.sqlite \
    QUEUE_SOCKET=/var/ossec/queue/sockets/queue

# The sidecar publishes NO ports. Health via process supervisor inside run.py.
CMD ["python3", "run.py"]