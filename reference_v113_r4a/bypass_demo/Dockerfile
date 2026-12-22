# Reference container for Proof-of-Silence(TM) v1.1.3-r4a FINAL bypass demo
# Mount your licensed PoS engine read-only at /opt/pos_engine at runtime.
FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/opt/pos_engine

RUN pip install --no-cache-dir cryptography==44.0.0 pydantic>=2.0 && \
    useradd --create-home --uid 10001 --shell /usr/sbin/nologin posdemo && \
    mkdir -p /app /work /opt/pos_engine && \
    chown posdemo:posdemo /work

COPY run_bypass_demo.py /app/run_bypass_demo.py
RUN chmod 0555 /app/run_bypass_demo.py

USER posdemo
WORKDIR /work

ENTRYPOINT ["python3", "/app/run_bypass_demo.py", "--inside-sandbox", "--pos-path", "/opt/pos_engine", "--workdir", "/work"]
