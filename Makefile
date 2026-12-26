.DEFAULT_GOAL := help
COMPOSE := docker compose

help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-16s\033[0m %s\n", $$1, $$2}'

lab: ## Build and start the whole lab
	$(COMPOSE) up -d --build --wait --wait-timeout 300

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

detections: ## Watch detections fire live
	$(COMPOSE) exec engine python -m bulwark_engine.tail

decisions: ## Watch scored decisions live, with every reason
	$(COMPOSE) exec scorer python -m bulwark_scorer.tail

attacker: ## Open a shell on the attacker box
	$(COMPOSE) exec attacker bash

smoke: ## Phase 1 gate: real traffic on every surface, checked end to end
	./scripts/smoke.sh

detect-smoke: ## Phase 2+3 gates: real attacks fire the right rules and verdicts, normal users nothing
	./scripts/detect_smoke.sh

respond-smoke: ## Phase 4 gate: real bans, account lock, unblock, kill switch, alerts
	./scripts/respond_smoke.sh

dash-smoke: ## Phase 5 gate: blocks trace to their reasons in the dashboard, its controls work
	./scripts/dash_smoke.sh

eval: ## Phase 6: run S1-S8 on a fresh lab, check the v1 targets, write results/ and the README table
	python3 simulator/run.py --fresh --readme

eval-quick: ## Shorter evaluation on a fresh lab (CI)
	python3 simulator/run.py --fresh --quick

dashboard: ## Print the dashboard address
	@echo "http://localhost:$${BULWARK_DASHBOARD_PORT:-3000}"

responder: ## Responder status (mode, bans, recent actions)
	$(COMPOSE) exec responder bulwark-responder ctl status

unblock: ## Remove a ban: make unblock IP=1.2.3.4
	$(COMPOSE) exec responder bulwark-responder ctl unblock $(IP)

mode: ## Show or set the responder mode: make mode M=dry-run
	$(COMPOSE) exec responder bulwark-responder ctl mode $(M)

lint: ## ruff check + format check
	ruff check .
	ruff format --check .

test: test-ingest test-engine test-scorer test-preblock test-responder test-webapp test-collector test-api ## Run all unit tests

test-ingest: ## Ingest unit tests
	cd ingest && python -m pytest -q

test-engine: ## Detection engine: rules, scenarios S1-S8 (set BULWARK_TEST_REDIS for runner tests)
	cd engine && python -m pytest -q

test-scorer: ## Scorer: enrichment, scoring, worked examples (set BULWARK_TEST_REDIS for runner tests)
	cd scorer && python -m pytest -q

test-preblock: ## Pre-block feeder unit tests
	cd preblock && python -m pytest -q

test-responder: ## Go responder (set BULWARK_TEST_REDIS for the Redis store tests)
	cd responder && go vet ./... && go test ./...

test-webapp: ## Web target unit tests
	cd lab/webapp && python -m pytest -q

test-api: ## Case store and API (set BULWARK_TEST_DATABASE and BULWARK_TEST_REDIS)
	cd api && python -m pytest -q

test-dashboard: ## Type-check the dashboard
	cd dashboard && npm ci --no-audit --no-fund && npx tsc --noEmit

test-collector: ## Collector parser tests (needs Docker)
	docker run --rm -e INGEST_TOKEN=test -v "$(CURDIR)/collector:/etc/vector:ro" \
		timberio/vector:0.48.0-debian test /etc/vector/vector.yaml /etc/vector/tests/parsers.test.yaml

.PHONY: lint help lab down reset ps logs tail detections decisions attacker smoke detect-smoke respond-smoke dash-smoke eval eval-quick dashboard responder unblock mode test test-ingest test-engine test-scorer test-preblock test-responder test-webapp test-collector test-api test-dashboard
