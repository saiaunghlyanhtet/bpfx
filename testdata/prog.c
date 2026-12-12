// Test program for the annotations. Built by "make testdata" with
// clang -O2 -g -target bpf -nostdinc: it uses no system headers, only the
// UAPI definitions copied into bpf_uapi.h.
#include "bpf_uapi.h"

#define SEC(name) __attribute__((section(name), used))
#define __uint(name, val) int (*name)[val]
#define __type(name, val) typeof(val) *name
#define __noinline __attribute__((noinline))

static void *(*bpf_map_lookup_elem)(void *map, const void *key) = (void *)1;
static long (*bpf_skb_load_bytes)(const void *skb, __u32 off, void *to, __u32 len) = (void *)26;

struct counter {
	__u64 packets;
	__u64 bytes;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 4);
	__type(key, __u32);
	__type(value, struct counter);
} counters SEC(".maps");

static __noinline int bump(__u32 slot, __u32 len)
{
	struct counter *c = bpf_map_lookup_elem(&counters, &slot);

	if (!c)
		return 0;
	c->packets++;
	c->bytes += len;
	return 1;
}

SEC("tcx/ingress")
int prog(struct __sk_buff *skb)
{
	__u8 proto;

	/* skb stays in a callee-saved register across the helper call */
	if (bpf_skb_load_bytes(skb, 23, &proto, 1) < 0)
		return 2;
	bump(proto & 3, skb->len);
	return skb->mark == 7 ? 2 : -1;
}

char __license[] SEC("license") = "GPL";
