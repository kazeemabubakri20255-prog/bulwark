# rsyslog: tails auth logs (inotify) and forwards lines to the collector, see docs/adr/0001
FROM debian:bookworm-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends rsyslog \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /var/spool/rsyslog

COPY rsyslog.conf /etc/rsyslog.conf

ENTRYPOINT ["rsyslogd", "-n", "-f", "/etc/rsyslog.conf"]
