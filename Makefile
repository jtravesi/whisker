# whisker. Everything runs in Docker: the host only needs Docker and Make.

SHELL := /bin/sh
.DEFAULT_GOAL := help

# Generated files are written as the host user, not root.
export HOST_UID := $(shell id -u)
export HOST_GID := $(shell id -g)

COMPOSE := docker compose
CHECK   := docker compose -f docker-compose.check.yml
E2E     := docker compose -f docker-compose.e2e.yml

.PHONY: help up down logs ps gen check check-backend check-rules check-trivy check-gateway check-zap check-signin check-web test-targets secret-key e2e

help: ## Show this help
	@awk 'BEGIN {FS = ":.*## "} /^[a-zA-Z_-]+:.*## / {printf "  %-14s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

up: .env ## Build and start the stack
	$(COMPOSE) build opengrep-image zap-image
	$(COMPOSE) up -d --build

down: ## Stop the stack (data volumes are kept)
	$(COMPOSE) down

logs: ## Follow the stack logs
	$(COMPOSE) logs -f

ps: ## Show stack containers
	$(COMPOSE) ps -a

.env:
	@echo ".env not found: run 'cp .env.example .env' and fill in the values" >&2; exit 1

gen: ## Regenerate code from docs/api/openapi.yaml, SQL, migrations and docs/ui/tokens.json
	$(CHECK) run --rm --build --no-deps backend-dev go generate ./...
	$(CHECK) run --rm --build --no-deps web-dev sh -c 'pnpm install --frozen-lockfile && pnpm gen'

check: check-backend check-web ## Lint, type check and tests (inside containers)

# Runs every step, tears down the check containers and fails if any step failed.
# The ZAP scans mostly wait, so they run at the same time as the light steps.
check-backend:
	@status=0; \
	$(CHECK) build --quiet backend-dev || exit 1; \
	echo "==> generated code up to date"; \
	$(CHECK) run --rm --no-deps backend-dev ./scripts/check-generated.sh || status=1; \
	echo "==> golangci-lint"; \
	$(CHECK) run --rm golangci-lint || status=1; \
	echo "==> go test"; \
	$(CHECK) run --rm backend-dev go test -race -count=1 ./... || status=1; \
	zap=$$(mktemp); $(MAKE) --no-print-directory check-zap > $$zap 2>&1 & zap_pid=$$!; \
	echo "==> opengrep rules"; \
	$(MAKE) --no-print-directory check-rules || status=1; \
	echo "==> trivy image"; \
	$(MAKE) --no-print-directory check-trivy || status=1; \
	echo "==> scope-gateway"; \
	$(MAKE) --no-print-directory check-gateway || status=1; \
	echo "==> zap"; \
	wait $$zap_pid || status=1; cat $$zap; rm -f $$zap; \
	echo "==> sign-in"; \
	$(MAKE) --no-print-directory check-signin || status=1; \
	$(CHECK) down --remove-orphans >/dev/null 2>&1; \
	if [ $$status -ne 0 ]; then echo "check-backend: FAILED" >&2; else echo "check-backend: OK"; fi; \
	exit $$status

# Runs the rule tests (`ruleid:` / `ok:` annotations) in the image the
# worker uses, sandboxed like a scan job. Then it scans a small application
# as the worker does, to see that values are followed between files.
OPENGREP_SANDBOX := --read-only --network none --cap-drop ALL --security-opt no-new-privileges:true \
	--memory 2g --pids-limit 256

check-rules:
	@docker build -q --build-context rules=./rules --build-context backend=./backend -t whisker-opengrep:local tools/opengrep >/dev/null
	@docker run --rm $(OPENGREP_SANDBOX) whisker-opengrep:local scan --test /rules
	@check="$(CHECK) run --rm --no-deps -T backend-dev go run ./internal/opengrep/opengrepcheck"; \
	args=$$($$check args) && [ -n "$$args" ] && \
	docker run --rm $(OPENGREP_SANDBOX) -u $$(id -u):$$(id -g) -v "$(CURDIR)/backend/internal/opengrep/opengrepcheck/app:/src:ro" \
		--entrypoint /usr/local/bin/opengrepscan whisker-opengrep:local $$args 2>/dev/null | $$check verify

# Builds the Trivy image, which verifies its signature and that every secret
# rule is mapped, and runs both jobs as the worker does: the adapter's own
# command in the job sandbox, on sample code and a small database made here
# (nothing is downloaded). The adapter then reads the output.
TRIVY_SANDBOX := --read-only --network none --cap-drop ALL --security-opt no-new-privileges:true \
	--memory 1g --pids-limit 256 --tmpfs /tmp:size=134217728,mode=1777,noexec,nosuid,nodev

check-trivy:
	@docker build -q --build-context backend=./backend --build-context taxonomy=./taxonomy \
		-t whisker-trivy:local tools/trivy >/dev/null
	@dir=$$(mktemp -d); trap 'rm -rf "$$dir"' EXIT; chmod 755 "$$dir"; \
	check="$(CHECK) run --rm --no-deps -v $$dir:/work backend-dev go run ./internal/trivy/trivycheck"; \
	$$check prepare /work && \
	for tool in trivy-sca trivy-secrets; do \
		xargs -d '\n' -a "$$dir/$$tool.args" docker run --rm $(TRIVY_SANDBOX) \
			-v "$$dir/src:/scan/src:ro" -v "$$dir/db:/trivy-db:ro" whisker-trivy:local \
			> "$$dir/$$tool.json" || exit 1; \
	done && \
	$$check verify /work

# Runs the real scope-gateway, a small application on another port of "this
# computer" and, like a scan's tool, containers without network that only have
# the socket of their scan. Everything happens in an internal network made
# here: nothing goes out.
GATEWAY_SANDBOX := --read-only --cap-drop ALL --security-opt no-new-privileges:true

check-gateway:
	@docker build -q --target runtime -t whisker-backend:local backend >/dev/null
	@dir=$$(mktemp -d); chmod 755 "$$dir"; id=whisker-gwcheck-$$$$; \
	trap 'docker rm -f $$id-gateway $$id-app >/dev/null 2>&1; \
		docker volume rm -f $$id-control $$id-scans >/dev/null 2>&1; \
		docker network rm $$id >/dev/null 2>&1; rm -rf "$$dir"' EXIT; \
	$(CHECK) run --rm --no-deps -e CGO_ENABLED=0 -v $$dir:/work backend-dev go build -o /work/check ./internal/gateway/gatewaycheck || exit 1; \
	tool="docker run --rm --network none $(GATEWAY_SANDBOX) -v $$dir:/work:ro --entrypoint /work/check"; \
	docker run --rm --network none -u $$(id -u):$$(id -g) -v $$dir:/work --entrypoint /work/check whisker-backend:local prepare /work/stack && \
	docker network create --internal $$id >/dev/null && \
	docker run -d --name $$id-app --network $$id $(GATEWAY_SANDBOX) -v $$dir:/work:ro \
		--entrypoint /work/check whisker-backend:local app >/dev/null && \
	app=$$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' $$id-app) && \
	docker run -d --name $$id-gateway --network $$id $(GATEWAY_SANDBOX) --add-host host.docker.internal:$$app \
		-v $$id-control:/run/whisker-control -v $$id-scans:/run/whisker-scans --tmpfs /run/whisker-gateway:uid=65532,mode=0700 \
		-v $$dir/stack:/run/whisker-stack:ro --entrypoint /usr/local/bin/scopegateway whisker-backend:local >/dev/null && \
	$$tool -v $$id-control:/run/whisker-control:ro whisker-backend:local open && \
	for scan in 1 2; do \
		$$tool --mount type=volume,src=$$id-scans,dst=/scan,readonly,volume-subpath=00000000-0000-4000-8000-00000000000$$scan \
			whisker-backend:local scan $$scan $$app || exit 1; \
	done && \
	$$tool -v $$id-control:/run/whisker-control:ro whisker-backend:local close || \
	{ docker logs $$id-gateway 2>&1 | tail -20; exit 1; }

# Scans tests/targets/shop with the real ZAP image, sandboxed like a scan job,
# through the real scope-gateway: a passive scan and a full one, at the same
# time (about a minute and a half). Everything happens in an internal network
# made here: nothing goes out.
ZAP_SANDBOX := --network none $(GATEWAY_SANDBOX) --memory 3g --memory-swap 3g --cpus 2 --pids-limit $$pids \
	--tmpfs /tmp:size=805306368,mode=1777,noexec,nosuid,nodev

check-zap:
	@docker build -q --target runtime -t whisker-backend:local backend >/dev/null
	@docker build -q --build-context backend=./backend -t whisker-zap:local tools/zap >/dev/null
	@docker build -q -t whisker-target-shop:local tests/targets/shop >/dev/null
	@dir=$$(mktemp -d); chmod 755 "$$dir"; id=whisker-zapcheck-$$$$; \
	trap 'docker rm -f $$id-gateway $$id-app $$id-access $$id-passive $$id-full $$id-form $$id-spa >/dev/null 2>&1; \
		docker volume rm -f $$id-control $$id-scans >/dev/null 2>&1; \
		docker network rm $$id >/dev/null 2>&1; rm -rf "$$dir"' EXIT; \
	$(CHECK) run --rm --no-deps -e CGO_ENABLED=0 -v $$dir:/work backend-dev go build -o /work/check ./internal/zap/zapcheck || exit 1; \
	mine="docker run --rm -e SCANS --network none -u $$(id -u):$$(id -g) -v $$dir:/work --entrypoint /work/check whisker-backend:local"; \
	$$mine prepare /work && \
	docker network create --internal $$id >/dev/null && \
	docker run -d --name $$id-app --network $$id $(GATEWAY_SANDBOX) whisker-target-shop:local >/dev/null && \
	app=$$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' $$id-app) && \
	docker run -d --name $$id-gateway --network $$id $(GATEWAY_SANDBOX) --add-host host.docker.internal:$$app \
		-v $$id-control:/run/whisker-control -v $$id-scans:/run/whisker-scans --tmpfs /run/whisker-gateway:uid=65532,mode=0700 \
		-v $$dir/stack:/run/whisker-stack:ro --entrypoint /usr/local/bin/scopegateway whisker-backend:local >/dev/null && \
	docker run -d --name $$id-access -e SCANS --network none $(GATEWAY_SANDBOX) -v $$dir:/work:ro -v $$id-control:/run/whisker-control:ro \
		--entrypoint /work/check whisker-backend:local access >/dev/null && \
	for i in $$(seq 100); do docker logs $$id-access 2>&1 | grep -q open && break; sleep 0.1; done && \
	n=0; for scan in passive full form spa; do n=$$((n + 1)); \
		case " $${SCANS:-$$scan} " in *" $$scan "*) ;; *) continue ;; esac; \
		case $$scan in form | spa) pids=1536 ;; *) pids=1024 ;; esac; \
		docker run --name $$id-$$scan $(ZAP_SANDBOX) --env-file $$dir/$$scan.env \
			--mount type=volume,src=$$id-scans,dst=/scan,readonly,volume-subpath=00000000-0000-4000-8000-00000000000$$n \
			whisker-zap:local > $$dir/$$scan.out 2> $$dir/$$scan.err & \
	done; wait; \
	docker stop -t 20 $$id-access >/dev/null && docker logs $$id-access > $$dir/states.json 2>/dev/null && \
	docker logs $$id-app > $$dir/app.log 2>&1 && { [ -z "$$KEEP" ] || cp -r $$dir $$KEEP; } && $$mine verify /work || \
	{ tail -n 20 $$dir/*.err; docker logs $$id-gateway 2>&1 | tail -n 5; exit 1; }

# Signs in to tests/targets/shop in every way (F-008), with the browser of the
# ZAP image, sandboxed like a login test, through the real scope-gateway.
check-signin:
	@docker build -q --target runtime -t whisker-backend:local backend >/dev/null
	@docker build -q --build-context backend=./backend -t whisker-zap:local tools/zap >/dev/null
	@docker build -q -t whisker-target-shop:local tests/targets/shop >/dev/null
	@backend/scripts/check-signin.sh '$(CHECK) run --rm --no-deps -e CGO_ENABLED=0 -v $$DIR:/work backend-dev go build -o /work/check ./internal/signin/engine/signincheck'

# Same pattern as check-backend: every step runs, failure is reported at the end.
check-web:
	@status=0; \
	$(CHECK) build --quiet web-dev || exit 1; \
	$(CHECK) run --rm --no-deps web-dev pnpm install --frozen-lockfile || exit 1; \
	for step in check:generated lint format:check typecheck test build; do \
		echo "==> $$step"; \
		$(CHECK) run --rm --no-deps -e NO_COLOR=1 web-dev pnpm -s $$step || status=1; \
	done; \
	if [ $$status -ne 0 ]; then echo "check-web: FAILED" >&2; else echo "check-web: OK"; fi; \
	exit $$status

# Throwaway credentials are generated for each run; the stack is removed after.
# The stack runs real scans: it needs the images of the tools, and leaves job
# containers and volumes (labelled with its uploads volume) to remove.
E2E_STACK := whisker-e2e_uploads
E2E_TRIVY_DB := whisker-e2e_trivy-db
# Removes the stack with its job containers and volumes. Also run first, for
# what an interrupted run left (its values only have to be set).
E2E_CLEAN = E2E_SECRETS_KEY=x E2E_ADMIN_PASSWORD=x E2E_DB_PASSWORD=x $(E2E) down --volumes --remove-orphans >/dev/null 2>&1; \
	docker ps -aq --filter label=whisker.stack=$(E2E_STACK) | xargs -r docker rm -f >/dev/null; \
	docker volume ls -q --filter label=whisker.stack=$(E2E_STACK) | xargs -r docker volume rm >/dev/null; \
	docker volume rm -f $(E2E_TRIVY_DB) >/dev/null

e2e: ## Browser end-to-end tests (Playwright) on a throwaway stack
	@docker build -q --target runtime -t whisker-backend:local backend >/dev/null
	@docker build -q --build-context rules=./rules --build-context backend=./backend -t whisker-opengrep:local tools/opengrep >/dev/null
	@docker build -q --build-context backend=./backend --build-context taxonomy=./taxonomy \
		-t whisker-trivy:local tools/trivy >/dev/null
	@docker build -q --build-context backend=./backend -t whisker-zap:local tools/zap >/dev/null
	@$(CHECK) run --rm --no-deps web-dev pnpm install --frozen-lockfile >/dev/null
	@$(E2E_CLEAN)
	@docker volume create $(E2E_TRIVY_DB) >/dev/null
	@dir=$$(mktemp -d); trap 'rm -rf "$$dir"' EXIT; chmod 755 "$$dir"; \
	$(CHECK) run --rm --no-deps -v $$dir:/work backend-dev go run ./internal/trivy/trivycheck database /work && \
	$(CHECK) run --rm --no-deps -u 0 -v $$dir:/in:ro -v $(E2E_TRIVY_DB):/out web-dev cp -r /in/. /out/
	@mkdir -p web/test-results
	@gen() { docker run --rm --network none whisker-backend:local secrets generate-key; }; \
	export E2E_SECRETS_KEY=$$(gen) E2E_ADMIN_PASSWORD=$$(gen) E2E_DB_PASSWORD=$$(gen); \
	status=0; \
	$(E2E) up -d --build --wait web || status=1; \
	if [ $$status -eq 0 ]; then $(E2E) run --rm playwright || status=1; fi; \
	if [ $$status -ne 0 ]; then $(E2E) logs --no-color api worker docker-proxy scope-gateway web > web/test-results/stack.log 2>&1; fi; \
	$(E2E_CLEAN); \
	if [ $$status -ne 0 ]; then echo "e2e: FAILED (see web/test-results)" >&2; else echo "e2e: OK"; fi; \
	exit $$status

secret-key: ## Print a new SECRETS_ENCRYPTION_KEY for .env
	@docker build -q --target runtime -t whisker-backend:local backend >/dev/null
	@docker run --rm --network none --read-only --cap-drop ALL whisker-backend:local secrets generate-key

# Where they listen: they are vulnerable, so never on the network. On Linux it
# is the address that containers have for this computer, to be able to scan
# them as localhost.
TARGETS_ADDR ?= $(if $(filter Linux,$(shell uname -s)),$(shell docker network inspect bridge -f '{{(index .IPAM.Config 0).Gateway}}'),127.0.0.1)

test-targets: ## Start the local vulnerable apps for integration tests
	@TARGETS_ADDR=$(TARGETS_ADDR) docker compose -f docker-compose.targets.yml up -d --build
	@echo "Listening on $(TARGETS_ADDR). See tests/targets/README.md to scan them, and to stop them."
