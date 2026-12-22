# Reverse proxy in front of the web app, like a real deployment.
FROM nginx:1.27-alpine

COPY nginx.conf /etc/nginx/nginx.conf
COPY entrypoint.sh /usr/local/bin/bulwark-entrypoint.sh
RUN chmod +x /usr/local/bin/bulwark-entrypoint.sh

EXPOSE 80
ENTRYPOINT ["/usr/local/bin/bulwark-entrypoint.sh"]
