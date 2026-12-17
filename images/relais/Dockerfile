# Base : ubuntu/squid:latest (Squid 6.13), empreinte relevée le 2026-12-17.
FROM ubuntu/squid@sha256:6a097f68bae708cedbabd6188d68c7e2e7a38cedd05a176e1cc0ba29e3bbe029
COPY squid.conf /etc/squid/squid.conf
RUN find / -xdev -perm /6000 -type f -exec chmod a-s {} + 2>/dev/null || true
ENTRYPOINT ["squid", "-N", "-f", "/etc/squid/squid.conf"]
