BACKEND := backend
ifeq ($(OS),Windows_NT)
PY := $(abspath $(BACKEND)/.venv/Scripts/python)
else
PY := $(abspath $(BACKEND)/.venv/bin/python)
endif

.PHONY: setup test migrate run worker up down web-setup web-test web-dev

setup:   ## Create backend virtualenv and install dependencies
	cd $(BACKEND) && uv venv .venv && uv pip install --python .venv -e ".[dev]"

test:    ## Run backend tests
	cd $(BACKEND) && $(PY) -m pytest

web-setup: ## Install frontend dependencies (needs npm registry access)
	cd frontend && npm ci

web-test:  ## Type-check, test and build the frontend
	cd frontend && npm run typecheck && npm test && npm run build

web-dev:   ## Run the UI dev server on :5173, proxying /api to CMP_API_URL (default http://localhost:8000)
	cd frontend && npm run dev

migrate: ## Apply database migrations (requires CMP_DATABASE_URL)
	cd $(BACKEND) && $(PY) -m alembic upgrade head

run:     ## Run the API locally (requires CMP_DATABASE_URL and CMP_MASTER_KEY)
	cd $(BACKEND) && $(PY) -m uvicorn app.main:create_app --factory --reload

worker:  ## Run a standalone job worker (requires CMP_DATABASE_URL and CMP_MASTER_KEY; use with CMP_JOB_EXECUTION=worker)
	cd $(BACKEND) && $(PY) -m app.jobs.worker

up:      ## Start the platform with Docker Compose
	docker compose -f deployment/docker-compose.yml --env-file deployment/.env up -d

down:
	docker compose -f deployment/docker-compose.yml --env-file deployment/.env down
