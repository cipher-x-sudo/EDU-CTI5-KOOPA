-- Runs once when the PostgreSQL container is first created.
-- Runtime role used by the API and workers: no ownership, so row-level security applies.
CREATE ROLE koopa_app LOGIN PASSWORD 'koopa_app';
GRANT CONNECT ON DATABASE koopa TO koopa_app;
