.PHONY: install test lint fmt safety replay clean

install:
	uv sync

test:
	uv run pytest

lint:
	uv run ruff check src tests
	uv run vidh safety check

fmt:
	uv run ruff format src tests
	uv run ruff check --fix src tests

safety:
	uv run vidh safety check
	uv run pytest tests/test_safety_grep.py tests/test_envelope.py

replay:
	uv run vidh replay fixtures/jupyterhub-1-next-url-htab
	uv run vidh replay fixtures/ragflow-2-scored-switch-ssrf

clean:
	rm -rf .pytest_cache .ruff_cache
