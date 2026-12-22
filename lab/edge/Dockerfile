FROM debian:bookworm-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends nftables iproute2 iputils-ping \
 && rm -rf /var/lib/apt/lists/*

COPY ruleset.nft.tmpl /etc/bulwark/ruleset.nft.tmpl
COPY entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod +x /usr/local/bin/entrypoint.sh

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
