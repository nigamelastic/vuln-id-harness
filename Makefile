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
	@for d in fixtures/*/; do \
		if [ -f "$$d/fixture.json" ]; then \
			echo "== replay $$d"; \
			uv run vidh replay "$$d" > /dev/null || exit 1; \
		fi; \
	done; echo "all replay fixtures passed"

clean:
	rm -rf .pytest_cache .ruff_cache

smoke:
	bash scripts/smoke_e2e.sh
