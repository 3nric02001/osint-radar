# Stage 1: subfinder bauen (bündelt viele passive Subdomain-Quellen)
# Go-Version und subfinder-Version sind bewusst gepinnt: "@latest" verlangt je nach Release eine neuere
# Go-Version als das Builder-Image hat (v2.17.0 braucht Go >= 1.26) und bricht den Build dann ab.
# Gebaut wird nativ für die Zielplattform (amd64 oder arm64, z. B. Apple Silicon); die Prüfsummen der
# Go-Module prüft "go install" automatisch gegen sum.golang.org.
# Aktualisieren: SUBFINDER_VERSION und ggf. GO_VERSION anheben (go-Zeile in subfinders go.mod beachten).
ARG GO_VERSION=1.26.11
FROM golang:${GO_VERSION}-alpine AS tools
ARG SUBFINDER_VERSION=v2.17.0
ENV CGO_ENABLED=0 GOTOOLCHAIN=local
RUN go install -trimpath -ldflags="-s -w" \
      github.com/projectdiscovery/subfinder/v2/cmd/subfinder@${SUBFINDER_VERSION} \
 && /go/bin/subfinder -version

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
# Smoke-Test: alle externen Werkzeuge müssen im Image lauffähig sein (bricht den Build sonst früh ab)
RUN subfinder -version \
 && exiftool -ver \
 && dnstwist --help >/dev/null \
 && theHarvester --help >/dev/null
COPY app ./app
RUN useradd -m radar && mkdir -p /srv/data && chown -R radar /srv/data
USER radar
VOLUME ["/srv/data"]
EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
