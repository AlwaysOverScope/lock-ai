.PHONY: all build build-static build-rust test test-race clean demo

BIN_DIR := bin
LOCKAI_BIN := $(BIN_DIR)/lockai
LOCKCTL_BIN := $(BIN_DIR)/lockctl
SHIM_BIN := $(BIN_DIR)/locksh-shim
GUESTD_BIN := $(BIN_DIR)/locksh-guestd

all: build

build: build-go build-rust

build-go:
	@mkdir -p $(BIN_DIR)
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o $(LOCKAI_BIN) ./cmd/lockai
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o $(LOCKCTL_BIN) ./cmd/lockctl
	@ls -lh $(LOCKAI_BIN) $(LOCKCTL_BIN)

build-rust:
	@mkdir -p $(BIN_DIR)
	cd rust/locksh-shim && RUSTFLAGS="-C target-feature=+crt-static" cargo build --release
	cp rust/locksh-shim/target/release/locksh-shim $(SHIM_BIN)
	cd rust/locksh-guestd && RUSTFLAGS="-C target-feature=+crt-static" cargo build --release
	cp rust/locksh-guestd/target/release/locksh-guestd $(GUESTD_BIN)
	@ls -lh $(SHIM_BIN) $(GUESTD_BIN)

build-static: build

test:
	go vet ./...
	go test -count=1 ./...
	cd rust/locksh-shim && cargo test --release
	cd rust/locksh-guestd && cargo test --release

test-race:
	go vet ./...
	go test -race -count=1 ./...
	cd rust/locksh-shim && cargo clippy --all-targets -- -D warnings && cargo test --release
	cd rust/locksh-guestd && cargo clippy --all-targets -- -D warnings && cargo test --release

clean:
	rm -rf $(BIN_DIR) .lockai-state
	cd rust/locksh-shim && cargo clean
	cd rust/locksh-guestd && cargo clean

demo: build
	./$(LOCKAI_BIN) demo
