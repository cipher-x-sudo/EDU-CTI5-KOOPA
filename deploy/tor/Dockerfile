# Tor SOCKS proxy for the darkweb onion collectors (metadata only). Reached as socks5h://tor:9050.
FROM alpine:3.21
RUN apk add --no-cache tor snowflake
COPY torrc /etc/tor/torrc
USER tor
CMD ["tor", "-f", "/etc/tor/torrc"]
