# Stage 1: subfinder bauen (bündelt viele passive Subdomain-Quellen)
FROM golang:1.24-alpine AS tools
RUN go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest

# Stage 2: theHarvester in eigener venv – pinnt viele Abhängigkeiten exakt (u. a. fastapi, httpx),
# die sich sonst mit denen der App beißen würden
FROM python:3.12-slim AS harvester
ARG THEHARVESTER_VERSION=4.9.2
RUN apt-get update && apt-get install -y --no-install-recommends git && rm -rf /var/lib/apt/lists/* \
 && python -m venv /opt/theharvester \
 && /opt/theharvester/bin/pip install --no-cache-dir "git+https://github.com/laramies/theHarvester@${THEHARVESTER_VERSION}"

# Stage 3: App
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /srv
# exiftool für Dokument-Metadaten (Debian-Paket, aktuelle Version – ältere < 12.24 hatten eine RCE-Lücke)
RUN apt-get update && apt-get install -y --no-install-recommends libimage-exiftool-perl \
 && rm -rf /var/lib/apt/lists/*
COPY --from=tools /go/bin/subfinder /usr/local/bin/subfinder
COPY --from=harvester /opt/theharvester /opt/theharvester
RUN ln -s /opt/theharvester/bin/theHarvester /usr/local/bin/theHarvester
COPY requirements.txt requirements-tools.txt ./
RUN pip install --no-cache-dir -r requirements.txt -r requirements-tools.txt
COPY app ./app
RUN useradd -m radar && mkdir -p /srv/data && chown -R radar /srv/data
USER radar
VOLUME ["/srv/data"]
EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
