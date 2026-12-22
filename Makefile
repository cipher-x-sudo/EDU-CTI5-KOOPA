# KOOPA quality gate (run from repo root).
.PHONY: check format lint test intelowl-up intelowl-down

PYTHON ?= python
BACKEND := backend

check:
	@bash scripts/check.sh

lint:
	cd $(BACKEND) && $(PYTHON) -m ruff check .

format:
	cd $(BACKEND) && $(PYTHON) -m ruff format .

test:
	cd $(BACKEND) && $(PYTHON) -m pytest -q

# IntelOwl (git submodule, pinned release). First run: copy docker/env_file_*_template to
# docker/env_file_* and set DJANGO_SECRET + DB passwords (see docs/modules/triage.md).
INTELOWL := integrations/intelowl
INTELOWL_COMPOSE := docker compose -p intelowl -f docker/default.yml -f docker/postgres.override.yml -f docker/redis.override.yml -f docker/nginx.override.yml

intelowl-up:
	cd $(INTELOWL) && $(INTELOWL_COMPOSE) up -d

intelowl-down:
	cd $(INTELOWL) && $(INTELOWL_COMPOSE) down
