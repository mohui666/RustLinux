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

.PHONY: run012 test012 test-legacy012 test-all
run012:
	./run --012 --legacy

test012: export RUSTLINUX_VERSION := 0.12
test012: check
	cargo clippy --locked --release --target x86_64-unknown-none -p kernel -p user --features shared/v012 -- -D warnings
	BUILD_FLAGS=--features=coverage ./scripts/build.sh
	cargo run --locked --quiet -p tools --bin smoke -- --coverage

test-legacy012: export RUSTLINUX_VERSION := 0.12
test-legacy012:
	./scripts/build.sh
	./scripts/legacy.sh --prepare
	cargo run --locked --quiet -p tools --bin smoke -- --legacy

test-all:
	$(MAKE) test
	$(MAKE) test-legacy
	$(MAKE) test012
	$(MAKE) test-legacy012
