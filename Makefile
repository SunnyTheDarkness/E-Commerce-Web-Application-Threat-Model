.PHONY: help install seed vulnerable hardened attacker test test-vulnerable test-hardened test-regression

help:
	@echo "Targets: install seed vulnerable hardened attacker test test-vulnerable test-hardened test-regression"
	@echo "Run server targets in separate terminals. seed and test targets reset demo data."

install:
	python -m pip install -r requirements.txt

# WARNING: seeding clears and recreates data/shop.db and the sample invoices.
seed:
	python -m app.common.seed

vulnerable:
	python -m app.vulnerable.app

hardened:
	python -m app.hardened.app

attacker:
	python -m http.server 5003 --bind 127.0.0.1 --directory demo/csrf_attacker

# Each suite uses fixtures that reseed the shared demo database.
test:
	python -m pytest -v

test-vulnerable:
	python -m pytest tests/test_vulnerable.py -v

test-hardened:
	python -m pytest tests/test_hardened.py -v

test-regression:
	python -m pytest tests/test_regression.py -v
