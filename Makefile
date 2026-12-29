# Makefile for CoreDNS views plugin
# ============================================================================

# ============================================================================
# Configuration
# ============================================================================

# Image configuration
IMAGE_REPOSITORY ?= ghcr.io/ardikabs
IMAGE_VERSION    ?= v1.15.0
IMG              ?= $(IMAGE_REPOSITORY)/coredns:$(IMAGE_VERSION)
PLATFORMS        ?= linux/amd64,linux/arm64

# Distribution configuration
DIST_PLATFORMS := darwin/amd64 darwin/arm64 linux/amd64 linux/arm64
OUTDIR         := bin

# Runtime configuration
COREFILE  ?= Corefile.example
DNS_PORT  ?= 10053
ZONES_DIR ?= ./zones

# Go configuration
GOCMD            ?= go
LDFLAGS          := -ldflags "-s -w"
GOLANGCI_VERSION ?= 2.13.2

# Test configuration
COVERAGE_DIR       ?= .coverage
COVERAGE_PROFILE   ?= $(COVERAGE_DIR)/coverage.out
COVERAGE_THRESHOLD ?= 60

# Colors for output
CYAN   := \033[36m
GREEN  := \033[32m
YELLOW := \033[33m
RED    := \033[31m
RESET  := \033[0m

# ============================================================================
# Default target
# ============================================================================

.PHONY: all
all: fmt vet build

# ============================================================================
##@ General
# ============================================================================

.PHONY: help
help: ## Display this help.
	@awk 'BEGIN {FS = ":.*##"; printf "\n$(CYAN)Usage:$(RESET)\n  make $(GREEN)<target>$(RESET)\n"} /^[a-zA-Z_0-9-]+:.*?##/ { printf "  $(GREEN)%-20s$(RESET) %s\n", $$1, $$2 } /^##@/ { printf "\n$(CYAN)%s$(RESET)\n", substr($$0, 5) }' $(MAKEFILE_LIST)

# ============================================================================
##@ Development
# ============================================================================

.PHONY: fmt
fmt: ## Format Go source files.
	@echo "$(CYAN)Formatting Go code...$(RESET)"
	@gofmt -l -s -w .
	@echo "$(GREEN)Formatting complete$(RESET)"

.PHONY: vet
vet: ## Run go vet.
	@echo "$(CYAN)Running go vet...$(RESET)"
	@$(GOCMD) vet ./...
	@echo "$(GREEN)go vet passed$(RESET)"

$(OUTDIR)/golangci-lint: $(OUTDIR)/golangci-lint-$(GOLANGCI_VERSION)
	@ln -sf golangci-lint-$(GOLANGCI_VERSION) $(OUTDIR)/golangci-lint

$(OUTDIR)/golangci-lint-$(GOLANGCI_VERSION):
	@mkdir -p $(OUTDIR)
	@echo "$(CYAN)Installing golangci-lint v$(GOLANGCI_VERSION)...$(RESET)"
	curl -sSfL https://raw.githubusercontent.com/golangci/golangci-lint/main/install.sh | sh -s -- -b $(OUTDIR) v$(GOLANGCI_VERSION)
	@mv $(OUTDIR)/golangci-lint "$@"

.PHONY: lint
lint: $(OUTDIR)/golangci-lint ## Run golangci-lint.
	@echo "$(CYAN)Linting code...$(RESET)"
	@$(OUTDIR)/golangci-lint run
	@echo "$(GREEN)Lint passed$(RESET)"

.PHONY: mod
mod: ## Download Go module dependencies.
	@$(GOCMD) mod download

.PHONY: tidy
tidy: ## Run go mod tidy.
	@$(GOCMD) mod tidy

.PHONY: verify
verify: fmt vet ## Verify code formatting and static checks leave a clean working tree.
	@if [ -n "$$(git status --porcelain)" ]; then \
		echo "$(RED)Error: Working directory is dirty after fmt$(RESET)"; \
		git status --porcelain; \
		exit 1; \
	fi
	@echo "$(GREEN)Verification passed$(RESET)"

# ============================================================================
##@ Testing
# ============================================================================

.PHONY: test
test: test-unit ## Run unit tests with race detector and coverage threshold check.
	@echo ""
	@echo "$(CYAN)Coverage Summary:$(RESET)"
	@$(GOCMD) tool cover -func=$(COVERAGE_PROFILE) | tail -1
	@echo "$(GREEN)Coverage report saved to: $(COVERAGE_PROFILE)$(RESET)"
	@echo "$(CYAN)Checking coverage threshold ($(COVERAGE_THRESHOLD)%)...$(RESET)"
	@COVERAGE=$$($(GOCMD) tool cover -func=$(COVERAGE_PROFILE) | tail -1 | awk '{print $$3}' | sed 's/%//'); \
	if [ $$(echo "$$COVERAGE < $(COVERAGE_THRESHOLD)" | bc -l) -eq 1 ]; then \
		echo "$(RED)Coverage $$COVERAGE% is below threshold $(COVERAGE_THRESHOLD)%$(RESET)"; \
		exit 1; \
	else \
		echo "$(GREEN)Coverage $$COVERAGE% meets threshold $(COVERAGE_THRESHOLD)%$(RESET)"; \
	fi

.PHONY: test-unit
test-unit: $(COVERAGE_DIR) ## Run unit tests with race detector.
	@echo "$(CYAN)Running unit tests...$(RESET)"
	@$(GOCMD) test . \
		-race \
		-cover \
		-coverprofile=$(COVERAGE_PROFILE) \
		-covermode=atomic \
		-count=1

.PHONY: bench
bench: ## Run client prefix trie benchmarks (10k CIDRs).
	@echo "$(CYAN)Running benchmarks...$(RESET)"
	@$(GOCMD) test -run=^$$ -bench=BenchmarkMatchClient -benchmem .

$(COVERAGE_DIR):
	@mkdir -p $(COVERAGE_DIR)

.PHONY: clean-coverage
clean-coverage: ## Remove coverage artifacts.
	@rm -rf $(COVERAGE_DIR) cover.out
	@echo "$(GREEN)Coverage files cleaned$(RESET)"

# ============================================================================
##@ Build & Run
# ============================================================================

.PHONY: build
build: fmt vet ## Build the CoreDNS binary with views plugin.
	@mkdir -p $(OUTDIR)
	@echo "$(CYAN)Building CoreDNS binary...$(RESET)"
	CGO_ENABLED=0 $(GOCMD) build $(LDFLAGS) -o $(OUTDIR)/coredns ./cmd/coredns
	@echo "$(GREEN)Binary built: $(OUTDIR)/coredns$(RESET)"

.PHONY: run
run: ## Run CoreDNS locally with COREFILE on DNS_PORT.
	@echo "$(CYAN)Starting CoreDNS (conf=$(COREFILE), port=$(DNS_PORT))...$(RESET)"
	$(GOCMD) run ./cmd/coredns -conf $(COREFILE) -dns.port=$(DNS_PORT)

.PHONY: seed
seed: ## Generate sample RFC 1035 fallback zone file into ZONES_DIR.
	@echo "$(CYAN)Generating sample zone files into $(ZONES_DIR)...$(RESET)"
	$(GOCMD) run ./cmd/seeds -out $(ZONES_DIR)
	@echo "$(GREEN)Zone files generated in $(ZONES_DIR)$(RESET)"

.PHONY: dist
dist: ## Cross-compile CoreDNS binaries for darwin/linux (amd64/arm64).
	@mkdir -p $(OUTDIR)
	@for platform in $(DIST_PLATFORMS); do \
		os=$${platform%/*}; \
		arch=$${platform#*/}; \
		out="$(OUTDIR)/coredns-$${os}-$${arch}"; \
		echo "$(CYAN)Building $${out}...$(RESET)"; \
		CGO_ENABLED=0 GOOS=$${os} GOARCH=$${arch} $(GOCMD) build $(LDFLAGS) -o "$${out}" ./cmd/coredns || exit 1; \
	done
	@echo "$(GREEN)Distribution binaries built in $(OUTDIR)/$(RESET)"

.PHONY: clean
clean: clean-coverage ## Clean build artifacts and coverage files.
	@rm -rf $(OUTDIR) coredns
	@echo "$(GREEN)Build artifacts cleaned$(RESET)"

# ============================================================================
##@ Container
# ============================================================================

.PHONY: docker-build
docker-build: ## Build container image locally.
	@echo "$(CYAN)Building Docker image $(IMG)...$(RESET)"
	docker build --no-cache -t $(IMG) .
	@echo "$(GREEN)Image built: $(IMG)$(RESET)"

.PHONY: docker-push
docker-push: ## Build and push multi-arch container image via buildx.
	@echo "$(CYAN)Building and pushing multi-arch Docker image $(IMG) ($(PLATFORMS))...$(RESET)"
	docker buildx build --push -t $(IMG) --platform $(PLATFORMS) .
	@echo "$(GREEN)Image pushed: $(IMG)$(RESET)"
