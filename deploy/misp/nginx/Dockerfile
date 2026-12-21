# Minimal web front for misp-core (php-fpm on :9002). Static webroot is copied from the
# misp-core image itself, so no MISP source clone is needed. Local lab only: plain HTTP.
FROM ghcr.io/misp/misp-docker/misp-core:v2.5.54 AS core

FROM nginx:1.27-alpine
COPY --from=core /var/www/MISP/app/webroot /var/www/MISP/app/webroot
COPY default.conf /etc/nginx/conf.d/default.conf
