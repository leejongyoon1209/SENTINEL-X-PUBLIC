.PHONY: setup up down restart logs ps health test integration-test lint format verify task-8.3-evaluate clean

ifeq ($(OS),Windows_NT)
GRADLE := .\gradlew.bat
PYTHON := python
HEALTH_COMMAND := powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts/health.ps1
else
GRADLE := ./gradlew
PYTHON := python3
HEALTH_COMMAND := sh scripts/health.sh
endif
setup:
	@test -f .env || cp .env.example .env
	@echo "Configuration ready."
up:
	docker compose up -d --build
down:
	docker compose down
restart: down up
logs:
	docker compose logs -f
ps:
	docker compose ps
health:
	$(HEALTH_COMMAND)
test:
	$(GRADLE) clean test
	cd apps/feature-service && $(PYTHON) -m uv run --group dev pytest
	cd apps/detection-service && $(PYTHON) -m uv run --group dev pytest
	cd tools/behavioral-dataset && $(PYTHON) -m uv run --group dev pytest
	cd apps/security-console && npm test
	cd packages/event-schemas && npm test
integration-test:
	$(GRADLE) integrationTest
lint:
	cd apps/feature-service && $(PYTHON) -m uv run --group dev ruff check . && $(PYTHON) -m uv run --group dev mypy src
	cd apps/detection-service && $(PYTHON) -m uv run --group dev ruff check . && $(PYTHON) -m uv run --group dev mypy src
	cd tools/behavioral-dataset && $(PYTHON) -m uv run --group dev ruff check . && $(PYTHON) -m uv run --group dev mypy src tests
	cd apps/security-console && npm run lint
format:
	cd apps/feature-service && uv run --group dev ruff format .
	cd apps/detection-service && uv run --group dev ruff format .
	cd tools/behavioral-dataset && uv run --group dev ruff format .
	cd apps/security-console && npm run format
verify: test integration-test lint
	cd apps/security-console && npm run build
	docker compose config --quiet
task-8.3-evaluate:
	cd tools/behavioral-dataset && $(PYTHON) -m uv run python -m sentinel_dataset.ml.operational_cli --repository ../.. --dataset ../../datasets/behavioral-auth-v1 --task-8-2-config configs/ml-baseline-v1.yaml --protocol configs/operational-evaluation-v1.yaml --artifacts .ml-artifacts --registry .ml-artifacts/results.jsonl --json-output results/task-8.3-operational-evaluation.json --markdown-output ../../docs/experiments/task-8.3-operational-evaluation.md
clean:
	docker compose down --volumes --remove-orphans
