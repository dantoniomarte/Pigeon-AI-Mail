# Pigeon Mail make targets

.DEFAULT_GOAL := help

.PHONY: help build test lint fmt verify clean run-local install-hooks

help: ## Show available targets
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-12s\033[0m %s\n", $$1, $$2}'

build: ## Build release binary
	cargo build --release

test: ## Run unit + integration tests (Rust + webmail)
	cargo test --workspace

lint: ## clippy + fmt check
	cargo clippy --workspace --all-targets -- -D warnings && cargo fmt --check

fmt: ## Format code
	@if [ -f Cargo.toml ]; then cargo fmt; fi

verify: ## Repo hygiene: secrets, placeholders, template leftovers
	scripts/verify-clean.sh

clean: ## Remove build artifacts
	@if [ -f Cargo.toml ]; then cargo clean; fi
	rm -rf node_modules web/node_modules web/dist

install-hooks: ## Install the pre-push hygiene hook
	@hookdir=$$(git rev-parse --git-path hooks); \
	mkdir -p "$$hookdir"; \
	cp scripts/hooks/pre-push "$$hookdir/pre-push"; \
	chmod +x "$$hookdir/pre-push"; \
	echo "installed pre-push hook in $$hookdir"

run-local: ## Build webmail + binary and start a local server on :8000 (demo DB in /tmp/pigeon-local)
	@cd web && npm run build
	@mkdir -p /tmp/pigeon-local && rm -rf /tmp/pigeon-local/web && cp -r web/dist /tmp/pigeon-local/web
	@# Generate the demo master key once, readable only by the current user.
	@if [ ! -f /tmp/pigeon-local/master.key ]; then \
		(umask 077 && openssl rand -hex 32 > /tmp/pigeon-local/master.key) || { \
			echo "✗ could not generate /tmp/pigeon-local/master.key" >&2; exit 1; }; \
		echo "generated demo master key: /tmp/pigeon-local/master.key"; \
	fi
	@pkill -f 'target/release/pigeon' 2>/dev/null || true
	@sleep 1
	@PIGEON_MASTER_KEY_FILE=/tmp/pigeon-local/master.key PIGEON_DB_PATH=/tmp/pigeon-local/pigeon.db \
		PIGEON_HTTP_ADDR=127.0.0.1:8000 PIGEON_SMTP_IN_ADDR=127.0.0.1:2525 \
		PIGEON_SMTP_OUT_ADDR=127.0.0.1:2525 PIGEON_SMTP_OUT_STARTTLS=opportunistic \
		PIGEON_SMTP_HOSTNAME=pigeon.local PIGEON_WEBMAIL=on \
		PIGEON_WEBMAIL_DIR=/tmp/pigeon-local/web \
		setsid nohup ./target/release/pigeon serve >> /tmp/pigeon-local/server.log 2>&1 < /dev/null &
	@# Fail the target unless the server answers 200 on /healthz: a background
	@# process that dies must not look like success.
	@for i in 1 2 3 4 5 6 7 8 9 10; do \
		code=$$(curl -s -o /dev/null -w '%{http_code}' --max-time 2 http://127.0.0.1:8000/healthz || true); \
		if [ "$$code" = "200" ]; then echo " · pigeon local ready on :8000"; exit 0; fi; \
		sleep 1; \
	done; \
	echo "✗ pigeon did not answer 200 on http://127.0.0.1:8000/healthz; last log lines:" >&2; \
	tail -n 20 /tmp/pigeon-local/server.log >&2 2>/dev/null || true; \
	exit 1
