.PHONY: demo test pytest lint typecheck clean

PYTHON ?= python3

demo:
	PYTHONPATH=src $(PYTHON) -m rbac_on_abac.demo

test:
	PYTHONPATH=src $(PYTHON) -m unittest discover -s tests -v

pytest:
	pytest -v

lint:
	ruff check src tests
	ruff format --check src tests

typecheck:
	mypy src

clean:
	rm -rf .pytest_cache .mypy_cache .ruff_cache htmlcov .coverage dist build *.egg-info
	find . -type d -name __pycache__ -exec rm -rf {} +
