# bpfx

`bpfx` explains BPF object files instruction by instruction. It shows what
`llvm-objdump` leaves out: the opcode's bit fields, and names for the numbers
in each instruction.

```
$ bpfx dis netker_bpf_bpfel.o -s netkit/peer
section netkit/peer  (r1 = struct __sk_buff *ctx)

nk_from_container  [global, slots 0..98, 792 bytes]
    ; netker.c:541  __u32 self = skb->ifindex;
       0:  61 12 28 00 00 00 00 00  w2 = *(u32 *)(r1 + 0x28)             ; read ctx->ifindex (struct __sk_buff +0x28)
           0x61 = 011 00 001  mode=MEM(0x60) size=W(4)(0x00) class=LDX(0x01) | dst=r2 src=r1 off=+40 imm=0
    ...
      24:  85 00 00 00 1a 00 00 00  call 0x1a                            ; helper 26: bpf_skb_load_bytes
      29:  85 10 00 00 28 03 00 00  call 0x328                           ; BPF call → from_container6 (.text slot 809)
      43:  18 01 00 00 00 00 00 00  r1 = 0x0 ll                          ; map netker_endpoints: Hash, max_entries 65536, key __be32, value struct endpoint, pinned by name
```
netker_bpf_bpfel.o object file is from [here](https://github.com/saiaunghlyanhtet/netker/blob/main/internal/datapath/netker_bpf_bpfel.o).

## What it annotates

| Annotation | Example |
| --- | --- |
| Opcode bit fields | `0x7b = 011 11 011  mode=MEM size=DW(8) class=STX` |
| Signed operands | `off=-16`, `imm=-28(-0x1c)` |
| Jump targets as absolute slots | `goto -0x17 ; → 6` |
| Helper names | `call 0x1a ; helper 26: bpf_skb_load_bytes` |
| BPF-to-BPF call targets, through relocations | `call 0x59 ; BPF call → from_container4 (.text slot 90)` |
| Map definitions from BTF | `map counters: Array, max_entries 4, key __u32, value struct counter` |
| Context fields, also through saved registers | `w1 = *(u32 *)(r6 + 0x24) ; read ctx->protocol (struct bpf_sock_addr +0x24)` |
| Source lines from BTF line info | `; netker.c:543  if ((void *)(eth + 1) > data_end) {` |

Everything is worked out from the object file. No root is needed.

## Usage

```
bpfx dis <object.o> [-s section] [-f function] [--brief] [--no-raw] [--no-source]
bpfx decode bf 26 00 00 00 00 00 00
```

`--brief` leaves out the bit-field line under each instruction.

## Build

```
make build   # bin/bpfx
make test
```

Go 1.26 or newer. Running the tests needs no LLVM; `make testdata` rebuilds
the test objects with clang, llvm-mc and llvm-objdump.

## License
GPL-2.0, see [LICENSE](LICENSE).