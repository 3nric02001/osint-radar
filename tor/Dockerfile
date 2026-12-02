# Minimaler Tor-Client als SOCKS-Proxy für das Modul tor_search (nur ausgehend, kein Relay/Exit)
FROM alpine:3.20
RUN apk add --no-cache tor && install -d -o tor -m 700 /var/lib/tor
COPY torrc /etc/tor/torrc
USER tor
EXPOSE 9050
HEALTHCHECK --interval=60s --timeout=15s --start-period=90s \
  CMD nc -z 127.0.0.1 9050 || exit 1
CMD ["tor", "-f", "/etc/tor/torrc"]
