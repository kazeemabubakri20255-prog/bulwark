.DEFAULT_GOAL := help
COMPOSE := docker compose

help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-16s\033[0m %s\n", $$1, $$2}'

lab: ## Build and start the whole lab
	$(COMPOSE) up -d --build --wait --wait-timeout 180

down: ## Stop the lab (keeps logs and events)
	$(COMPOSE) down

reset: ## Stop the lab and delete all its data
	$(COMPOSE) down -v

ps: ## Show service status
	$(COMPOSE) ps

logs: ## Follow logs of every service
	$(COMPOSE) logs -f --tail=50

tail: ## Watch AuthEvents arrive live
	$(COMPOSE) exec ingest python -m bulwark_ingest.tail

attacker: ## Open a shell on the attacker box
	$(COMPOSE) exec attacker bash

smoke: ## Phase 1 gate: real traffic on every surface, checked end to end
	./scripts/smoke.sh

test: test-ingest test-webapp test-collector ## Run all unit tests

test-ingest: ## Ingest unit tests
	cd ingest && python -m pytest -q

test-webapp: ## Web target unit tests
	cd lab/webapp && python -m pytest -q

test-collector: ## Collector parser tests (needs Docker)
	docker run --rm -e INGEST_TOKEN=test -v "$(CURDIR)/collector:/etc/vector:ro" \
		timberio/vector:0.48.0-debian test /etc/vector/vector.yaml /etc/vector/tests/parsers.test.yaml

.PHONY: help lab down reset ps logs tail attacker smoke test test-ingest test-webapp test-collector
