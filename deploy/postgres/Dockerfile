# init.sql is baked in (not bind-mounted) so it works where the host drive isn't shared with Docker.
FROM postgres:16-alpine
COPY init.sql /docker-entrypoint-initdb.d/10-roles.sql
