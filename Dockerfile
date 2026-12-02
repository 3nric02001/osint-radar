# Stage 1: subfinder bauen (bündelt viele passive Subdomain-Quellen)
FROM golang:1.24-alpine AS tools
RUN go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest

# Stage 2: App
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /srv
COPY --from=tools /go/bin/subfinder /usr/local/bin/subfinder
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app ./app
RUN useradd -m radar && mkdir -p /srv/data && chown -R radar /srv/data
USER radar
VOLUME ["/srv/data"]
EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
