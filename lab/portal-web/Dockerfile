FROM nginx:1.27-alpine
COPY nginx.conf /etc/nginx/nginx.conf
COPY html /usr/share/nginx/html
COPY entrypoint.sh /usr/local/bin/bulwark-entrypoint.sh
RUN chmod +x /usr/local/bin/bulwark-entrypoint.sh
EXPOSE 80
HEALTHCHECK --interval=5s --timeout=3s --retries=10 \
  CMD wget -qO- http://127.0.0.1/ >/dev/null 2>&1 || exit 1
ENTRYPOINT ["/usr/local/bin/bulwark-entrypoint.sh"]
