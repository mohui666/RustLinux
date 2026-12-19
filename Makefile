PYTHON ?= python3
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
	./scripts/check-readme
	./scripts/check-mainline
	cargo fmt --all -- --check
	rustfmt --check --edition 2024 crates/kernel/boot/uefi.rs
	cargo clippy --locked --all-targets -- -D warnings
	cargo clippy --locked --release --target x86_64-unknown-none -p kernel -p user -- -D warnings
	cargo test --locked -p shared -p tools

smoke:
	BUILD_FLAGS=--features=coverage ./scripts/build.sh
	cargo run --locked --quiet -p tools --bin smoke -- --coverage

test: check smoke

.PHONY: test-all
test-all: test
	$(PYTHON) scripts/check-graphics
