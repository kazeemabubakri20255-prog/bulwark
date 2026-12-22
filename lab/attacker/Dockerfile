# Attacker box for the lab: Hydra plus scripting tools.
# Lives on the "outside" network and can only reach targets through the edge.
FROM debian:bookworm-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends hydra curl python3 iproute2 iputils-ping ca-certificates \
 && rm -rf /var/lib/apt/lists/*

COPY wordlists /wordlists
COPY entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod +x /usr/local/bin/entrypoint.sh

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
