# RedBlueAI Safeguard — developer & build tasks.
.DEFAULT_GOAL := help

IMAGE_PREFIX ?= safeguard
IMAGE_TAG    ?= latest
EGRESS_NET   ?= safeguard-egress

.PHONY: help
help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) \
		| awk 'BEGIN{FS=":.*?## "}{printf "  \033[36m%-18s\033[0m %s\n", $$1, $$2}'

.PHONY: install
install: ## Install the package + dev deps into the current environment
	pip install -e ".[dev]"

.PHONY: test
test: ## Run the test suite
	pytest -q

.PHONY: lint
lint: ## Static checks (ruff if present, else compileall)
	@ruff check safeguard tests 2>/dev/null || python -m compileall -q safeguard

.PHONY: egress-net
egress-net: ## Create the default-deny egress network (run once per host)
	@docker network inspect $(EGRESS_NET) >/dev/null 2>&1 \
		|| docker network create --internal $(EGRESS_NET)

.PHONY: sandbox-build
sandbox-build: ## Build the recon + scan tool-runner images
	docker build -f sandbox/recon-runner.Dockerfile -t $(IMAGE_PREFIX)/recon-runner:$(IMAGE_TAG) .
	docker build -f sandbox/scan-runner.Dockerfile  -t $(IMAGE_PREFIX)/scan-runner:$(IMAGE_TAG) .

.PHONY: agent-build
agent-build: ## Build the Safeguard agent image
	docker build -f sandbox/agent.Dockerfile -t $(IMAGE_PREFIX)/agent:$(IMAGE_TAG) .

.PHONY: build
build: sandbox-build agent-build ## Build all images

.PHONY: test-target
test-target: ## Stand up a local, in-scope vulnerable target (OWASP Juice Shop)
	docker run --rm -d --name safeguard-juice -p 127.0.0.1:3000:3000 \
		bkimminich/juice-shop
	@echo "Juice Shop on http://127.0.0.1:3000  (stop: make test-target-down)"

.PHONY: test-target-down
test-target-down: ## Stop the local vulnerable target
	-docker rm -f safeguard-juice
