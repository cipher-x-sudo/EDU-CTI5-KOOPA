FROM nginx:1.18-alpine

RUN apk add --no-cache openssl \
 && mkdir -p /etc/nginx/certs /usr/share/nginx/html \
 && printf '<html><body><h1>KOOPA lab target</h1></body></html>' > /usr/share/nginx/html/index.html \
 && openssl req -x509 -newkey rsa:2048 -keyout /etc/nginx/certs/key.pem -out /etc/nginx/certs/cert.pem \
      -days 1 -nodes -subj "/CN=lab-target" \
 && touch -d "2020-01-01" /etc/nginx/certs/cert.pem

COPY nginx.conf /etc/nginx/conf.d/default.conf

EXPOSE 80 443