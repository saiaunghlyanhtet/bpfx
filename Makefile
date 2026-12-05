.PHONY: build test fmt vet testdata

build:
	CGO_ENABLED=0 go build -o bin/bpfx ./cmd/bpfx

test:
	go test ./...

fmt:
	gofmt -w .

vet:
	go vet ./...

# The test objects and the golden llvm-objdump listing are committed, so
# "go test" needs no LLVM. Rebuild them after changing testdata/*.s or *.c;
# prog.o's slot numbers depend on the clang version (tests assert them).
CLANG ?= clang
LLVM_MC ?= llvm-mc
LLVM_OBJDUMP ?= llvm-objdump

testdata:
	$(LLVM_MC) -triple bpfel -mcpu=v4 -filetype=obj -o testdata/all.o testdata/all.s
	$(LLVM_OBJDUMP) -d --no-show-raw-insn testdata/all.o > testdata/all.objdump
	$(CLANG) -O2 -g -target bpf -c testdata/prog.c -o testdata/prog.o
