GO ?= go
DWSPLIT_SOURCE ?= ../openwrt-carrier-routing-dwsplit
KERNEL_ARCH ?= arm64

.PHONY: build test test-management-ui vet check samples compat-local test-dwsplit-local lab-demo kernel-test-binary unified-source-check

unified-source-check:
	python3 tools/check_unified_source.py --source "$(DWSPLIT_SOURCE)"

kernel-test-binary:
	mkdir -p build
	GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off CGO_ENABLED=0 GOOS=linux GOARCH=$(KERNEL_ARCH) $(GO) test -mod=vendor -c -o build/netnslab.test-linux-$(KERNEL_ARCH) ./internal/netnslab
	GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off CGO_ENABLED=0 GOOS=linux GOARCH=$(KERNEL_ARCH) $(GO) test -mod=vendor -c -o build/unified.test-linux-$(KERNEL_ARCH) ./internal/unified
	GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off CGO_ENABLED=0 GOOS=linux GOARCH=$(KERNEL_ARCH) $(GO) build -mod=vendor -trimpath -o build/dwsplit-exec-linux-$(KERNEL_ARCH) ./cmd/dwsplit-exec
	GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off CGO_ENABLED=0 GOOS=linux GOARCH=$(KERNEL_ARCH) $(GO) build -mod=vendor -trimpath -o build/hpc-agent-linux-$(KERNEL_ARCH) ./cmd/hpc-agent
	GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off CGO_ENABLED=0 GOOS=linux GOARCH=$(KERNEL_ARCH) $(GO) build -mod=vendor -trimpath -o build/sdwan-engine-linux-$(KERNEL_ARCH) ./cmd/sdwan-engine

build:
	GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off $(GO) build -mod=vendor -trimpath -o bin/hpc ./cmd/hpc
	GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off $(GO) build -mod=vendor -trimpath -o bin/hpc-manage ./cmd/hpc-manage
	GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off $(GO) build -mod=vendor -trimpath -o bin/hpc-agent ./cmd/hpc-agent
	GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off $(GO) build -mod=vendor -trimpath -o bin/hpc-lab ./cmd/hpc-lab
	GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off $(GO) build -mod=vendor -trimpath -o bin/dwsplit-exec ./cmd/dwsplit-exec
	GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off $(GO) build -mod=vendor -trimpath -o bin/sdwan-engine ./cmd/sdwan-engine

test:
	GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off $(GO) test -mod=vendor -race ./...

test-management-ui:
	node --check internal/management/static/app.js
	node --test tools/management-model.test.cjs

vet:
	GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off $(GO) vet -mod=vendor ./...

check: test vet

compat-local: build
	./bin/hpc compat --config examples/dwsplit-lab.yaml --dwsplit-source "$(DWSPLIT_SOURCE)"

test-dwsplit-local:
	python3 tools/test_dwsplit_local.py --source "$(DWSPLIT_SOURCE)"

lab-demo: build
	@TASK_LAB_DIR=$$(mktemp -d /tmp/hpc-lab-demo.XXXXXX); \
	./bin/hpc-lab demo --state-dir "$$TASK_LAB_DIR" --environment examples/executor-environment.yaml --config examples/executor.yaml --dwsplit-source "$(DWSPLIT_SOURCE)" --health examples/health.yaml --at 2026-10-16T10:00:20+08:00

samples: build
	./bin/hpc schema > docs/policy-bundle.schema.json
	./bin/hpc compile --config examples/draft.yaml > examples/draft.plan.json
	./bin/hpc compile --config examples/lab.yaml > examples/lab.plan.json
	./bin/hpc explain --config examples/lab.yaml --source 192.0.2.20 --domain api.ai.example.com --health examples/health.yaml > examples/ai.decision.json
	./bin/hpc explain --config examples/lab.yaml --source 192.0.2.20 --domain api.ai.example.com > examples/blocked.decision.json
	./bin/hpc compat --config examples/dwsplit-lab.yaml --dwsplit-source internal/policy/testdata/dwsplit-1.4.4 > examples/dwsplit.compat.json
	./bin/hpc compile --config examples/dwsplit-lab.yaml --dwsplit-source internal/policy/testdata/dwsplit-1.4.4 > examples/dwsplit.plan.json
