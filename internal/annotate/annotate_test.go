package annotate

import (
	"strings"
	"testing"

	"github.com/saiaunghlyanhtet/bpfx/internal/object"
)

// testdata/prog.o is built from testdata/prog.c by "make testdata".
func TestAnnotateProg(t *testing.T) {
	obj, err := object.Open("../../testdata/prog.o")
	if err != nil {
		t.Fatal(err)
	}
	an := New(obj)
	notes := map[string]map[int][]string{}
	for _, sec := range obj.Sections {
		res := an.Annotate(sec)
		notes[sec.Name] = res.Notes
		if sec.Name == "tcx/ingress" && res.CtxType != "__sk_buff" {
			t.Errorf("tcx/ingress ctx: got %q, want __sk_buff", res.CtxType)
		}
	}

	// Slot numbers depend on the clang version, so each note is looked for
	// anywhere in its section.
	want := []struct {
		section string
		note    string
	}{
		{"tcx/ingress", "helper 26: bpf_skb_load_bytes"},
		// skb is kept in a callee-saved register across the helper call.
		{"tcx/ingress", "read ctx->len (struct __sk_buff +0x0)"},
		{"tcx/ingress", "read ctx->mark (struct __sk_buff +0x8)"},
		{"tcx/ingress", "BPF call → bump (.text slot 0)"},
		{".text", "map counters: Array, max_entries 4, key __u32, value struct counter"},
		{".text", "helper 1: bpf_map_lookup_elem"},
	}
	for _, w := range want {
		if !sectionHas(notes[w.section], w.note) {
			t.Errorf("%s: no note %q in %v", w.section, w.note, notes[w.section])
		}
	}

	// r1 is the ctx only in the program's entry function, not in bump.
	for slot, ns := range notes[".text"] {
		for _, n := range ns {
			if strings.Contains(n, "ctx->") {
				t.Errorf(".text slot %d: unexpected ctx note %q", slot, n)
			}
		}
	}
}

func sectionHas(notes map[int][]string, s string) bool {
	for _, ns := range notes {
		for _, n := range ns {
			if n == s {
				return true
			}
		}
	}
	return false
}

func TestHelperName(t *testing.T) {
	for id, want := range map[int32]string{
		1:     "bpf_map_lookup_elem",
		10:    "bpf_l3_csum_replace",
		26:    "bpf_skb_load_bytes",
		155:   "bpf_redirect_peer",
		99999: "unknown helper",
	} {
		if got := HelperName(id); got != want {
			t.Errorf("HelperName(%d) = %q, want %q", id, got, want)
		}
	}
}

func TestCtxTypeFor(t *testing.T) {
	for sec, want := range map[string]string{
		"netkit/peer":       "__sk_buff",
		"tcx/ingress":       "__sk_buff",
		"xdp":               "xdp_md",
		"cgroup/connect4":   "bpf_sock_addr",
		"cgroup_skb/egress": "__sk_buff",
		"kprobe/foo":        "",
	} {
		if got := CtxTypeFor(sec); got != want {
			t.Errorf("CtxTypeFor(%q) = %q, want %q", sec, got, want)
		}
	}
}
