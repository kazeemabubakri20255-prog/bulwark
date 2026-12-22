# Log shipper: tails the targets' auth logs with inotify (instant) and
# forwards each line to the collector over TCP. Offsets are saved to disk,
# and a disk-assisted queue holds lines while the collector is down, so
# nothing is lost across restarts.
FROM debian:bookworm-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends rsyslog \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /var/spool/rsyslog

COPY rsyslog.conf /etc/rsyslog.conf

ENTRYPOINT ["rsyslogd", "-n", "-f", "/etc/rsyslog.conf"]
