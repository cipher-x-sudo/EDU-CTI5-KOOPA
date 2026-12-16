# KOOPA quality gate (run from repo root).
.PHONY: check format lint test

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
