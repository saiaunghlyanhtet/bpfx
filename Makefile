.PHONY: build test fmt vet lint testdata check-testdata

build:
	CGO_ENABLED=0 go build -o bin/bpfx ./cmd/bpfx

test:
	go test ./...

fmt:
	gofmt -w .

vet:
	go vet ./...

# What the lint workflow runs (golangci-lint v2, see .golangci.yml).
lint:
	golangci-lint run ./...
	go mod tidy -diff

# The test objects and the golden llvm-objdump listing are committed, so
# "go test" needs no LLVM. They're built in a pinned container (the same
# image netker builds its BPF objects in: Debian trixie, clang-19, llvm-19)
# so the output is byte-identical everywhere; prog.o's slot numbers depend
# on the clang version and the tests assert them. Rebuild after changing
# testdata/*.s or testdata/*.c.
TESTDATA_BUILDER = golang:1.26.4-trixie@sha256:68b7145ec43d1820b9a56704554b53d1520aa2a15cb5233e374188a31b2a1bce

testdata:
	docker run --rm -v $(CURDIR)/testdata:/t -w /t -e DEBIAN_FRONTEND=noninteractive $(TESTDATA_BUILDER) sh -c \
		'apt-get update -qq >/dev/null && apt-get install -y -qq --no-install-recommends clang-19 llvm-19 linux-libc-dev >/dev/null && \
		 ln -s /usr/include/$$(uname -m)-linux-gnu/asm /usr/include/asm && \
		 llvm-mc-19 -triple bpfel -mcpu=v4 -filetype=obj -o all.o all.s && \
		 llvm-objdump-19 -d --mcpu=v4 --no-show-raw-insn all.o > all.objdump && \
		 clang-19 -O2 -g -target bpf -c prog.c -o prog.o && \
		 chown $(shell id -u):$(shell id -g) all.o all.objdump prog.o'

# Fails if the committed test objects don't match testdata/*.s and *.c.
check-testdata: testdata
	git diff --exit-code -- testdata/
