# hale-guard: the kernel part (C, compiled by clang for the kernel's own machine) and the service (Go).
PREFIX  ?= /usr
DESTDIR ?=
GO      ?= go
CLANG   ?= clang
STRIP   ?= llvm-strip
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo 0.1)

root    := $(DESTDIR)$(PREFIX)
kernel  := internal/kernel/guard.bpf.o
sources := $(shell find cmd internal -name '*.go') go.mod go.sum
warn    := -Wall -Wextra -Werror -Wno-unused-function -Wno-missing-declarations
# What our copies of the helpers of ui have as their own, as tests/vm/own.diff keeps it.
own     := for f in machine.py initramfs.py; do diff ../ui/tests/vm/$$f tests/vm/$$f; done

.PHONY: build check copies vm install

build: build/hale-guard

# One build for every kernel. The debugging sections go, the types (BTF) stay: the loader needs them.
$(kernel): $(wildcard internal/kernel/bpf/*)
	$(CLANG) -O2 -g -target bpf -mcpu=v3 $(warn) -ffile-prefix-map=$(CURDIR)/= -c internal/kernel/bpf/guard.bpf.c -o $@
	$(STRIP) -g $@

build/hale-guard: $(sources) $(kernel)
	@mkdir -p build
	CGO_ENABLED=0 $(GO) build -trimpath -buildvcs=false -ldflags '-s -w -X main.Version=$(VERSION)' -o $@ ./cmd/hale-guard

# Without the kernel part in place nothing compiles, hence the dependency.
check: $(kernel) copies
	@test -z "$$(gofmt -l cmd internal tests)" || { echo "run gofmt on:"; gofmt -l cmd internal tests; exit 1; }
	$(GO) vet ./...
	@if command -v staticcheck >/dev/null; then echo staticcheck ./...; staticcheck ./...; \
	else echo "staticcheck is not installed, skipping (go install honnef.co/go/tools/cmd/staticcheck@latest)"; fi
	$(GO) test -race ./...

# A repair in the helpers of ui belongs in ours, and the other way round, so this says when they have drifted apart.
# It stops nothing: only the tests in QEMU use them.
copies:
	@if [ ! -d ../ui/tests/vm ]; then echo "ui is not next to this one, so the copies of its helpers were not compared"; \
	elif ! { $(own); } | cmp -s - tests/vm/own.diff; then \
		echo "tests/vm/machine.py or initramfs.py has drifted away from ui. Bring them together, then write own.diff anew:"; \
		echo '  { $(own); } >tests/vm/own.diff'; fi

# The real thing in QEMU, without KVM. TREE is an unpacked image with its kernel.
vm: build build/attempts copies
	python3 tests/vm/rules.py "$(TREE)" build

build/attempts: $(wildcard tests/attempts/*.go) go.mod go.sum
	@mkdir -p build
	CGO_ENABLED=0 $(GO) build -trimpath -buildvcs=false -o $@ ./tests/attempts

install:
	install -Dm755 -t $(root)/libexec/hale build/hale-guard
	install -Dm644 -t $(root)/lib/systemd/system data/systemd/hale-guard.service
	install -Dm644 -t $(root)/share/hale data/share/guard.json
