export PATH := $(HOME)/.cargo/bin:/opt/homebrew/bin:/usr/local/bin:$(PATH)

.PHONY: run build fresh test smoke check
run:
	./run

build:
	./scripts/build.sh

fresh:
	./run --fresh

check:
	cargo fmt --all -- --check
	cargo clippy --locked --all-targets -- -D warnings
	cargo clippy --locked --release --target x86_64-unknown-none -p kernel -p user -- -D warnings
	cargo test --locked -p shared -p tools

smoke: build
	cargo run --locked --quiet -p tools --bin smoke

test: check smoke
