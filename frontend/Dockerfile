# stable-alpine rather than a bare "alpine": a named channel is re-pulled when
# it moves, where an old cached "alpine" image can sit unpatched for years.
FROM nginx:stable-alpine
COPY app /usr/share/nginx/html
COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY security-headers.conf /etc/nginx/security-headers.conf
COPY inject-config.sh /docker-entrypoint.d/40-inject-config.sh
RUN chmod +x /docker-entrypoint.d/40-inject-config.sh
EXPOSE 80
