PYTHON ?= python3

.PHONY: dev dev-test
dev:
	@exec $(PYTHON) -I -u scripts/dev.py

dev-test:
	@exec $(PYTHON) -B -u tests/dev.py
