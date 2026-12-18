export PATH := $(HOME)/.cargo/bin:/opt/homebrew/bin:/usr/local/bin:$(PATH)

.PHONY: run build fresh test smoke check
run:
	./run

build:
	./scripts/build.sh

fresh:
	./run --fresh

check:
	./scripts/check-layout
	./scripts/check-mainline
	cargo fmt --all -- --check
	cargo clippy --locked --all-targets -- -D warnings
	cargo clippy --locked --release --target x86_64-unknown-none -p kernel -p user -- -D warnings
	cargo test --locked -p shared -p tools

smoke:
	BUILD_FLAGS=--features=coverage ./scripts/build.sh
	cargo run --locked --quiet -p tools --bin smoke -- --coverage

test: check smoke

.PHONY: legacy test-legacy
legacy:
	./run --legacy

test-legacy: build
	./scripts/legacy.sh --prepare
	cargo run --locked --quiet -p tools --bin smoke -- --legacy

.PHONY: test-all
test-all:
	$(MAKE) test
	$(MAKE) test-legacy
