FROM python:3.13-slim-bookworm@sha256:67a1e1f215ccda113cfc024e8639049257e88f273898f595b61476d128d387e8

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN useradd --create-home --uid 10001 --shell /usr/sbin/nologin ingest

WORKDIR /app
COPY --chown=ingest:ingest pcap_ingest.py check_index.py ./

USER ingest
CMD ["python", "/app/pcap_ingest.py"]
