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
	rustfmt --check --edition 2024 crates/kernel/boot/uefi.rs crates/user/linux/probe.rs
	cargo clippy --locked --all-targets -- -D warnings
	cargo clippy --locked --release --target x86_64-unknown-none -p kernel -p user -- -D warnings
	cargo test --locked -p shared -p tools

target/images/linux-probe: RELOCATION=static
target/images/linux-pie: RELOCATION=pic
target/images/linux-probe target/images/linux-pie: crates/user/linux/probe.rs rust-toolchain.toml Makefile
	mkdir -p target/images
	rustc --edition=2024 --target=x86_64-unknown-linux-musl -C linker=rust-lld \
	    -C panic=abort -C relocation-model=$(RELOCATION) -C opt-level=s -C strip=debuginfo \
	    --remap-path-prefix="$(HOME)=/build" -Dwarnings -o $@ $<

smoke: target/images/linux-probe target/images/linux-pie
	BUILD_FLAGS=--features=coverage ./scripts/build.sh
	cargo run --locked --quiet -p tools --bin smoke -- --coverage --linux-probe

test: check smoke

.PHONY: test-all
test-all: test
	$(PYTHON) scripts/check-graphics
