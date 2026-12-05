package annotate

import (
	"fmt"
	"strings"

	"github.com/cilium/ebpf/btf"

	"github.com/saiaunghlyanhtet/bpfx/internal/object"
)

// ctxPrefixes maps libbpf section name prefixes to the context struct the
// program receives in r1. Longer, more specific prefixes come first.
var ctxPrefixes = []struct{ prefix, typ string }{
	{"cgroup/connect", "bpf_sock_addr"},
	{"cgroup/bind", "bpf_sock_addr"},
	{"cgroup/sendmsg", "bpf_sock_addr"},
	{"cgroup/recvmsg", "bpf_sock_addr"},
	{"cgroup/getpeername", "bpf_sock_addr"},
	{"cgroup/getsockname", "bpf_sock_addr"},
	{"cgroup/sock_create", "bpf_sock"},
	{"cgroup/sock_release", "bpf_sock"},
	{"cgroup/post_bind", "bpf_sock"},
	{"cgroup/sock", "bpf_sock"},
	{"cgroup/getsockopt", "bpf_sockopt"},
	{"cgroup/setsockopt", "bpf_sockopt"},
	{"cgroup/sysctl", "bpf_sysctl"},
	{"cgroup/dev", "bpf_cgroup_dev_ctx"},
	{"cgroup_skb/", "__sk_buff"},
	{"sockops", "bpf_sock_ops"},
	{"sk_msg", "sk_msg_md"},
	{"sk_skb", "__sk_buff"},
	{"sk_lookup", "bpf_sk_lookup"},
	{"xdp", "xdp_md"},
	{"netkit/", "__sk_buff"},
	{"tcx/", "__sk_buff"},
	{"tc", "__sk_buff"},
	{"classifier", "__sk_buff"},
	{"action", "__sk_buff"},
	{"socket", "__sk_buff"},
	{"lwt_", "__sk_buff"},
	{"flow_dissector", "__sk_buff"},
	{"perf_event", "bpf_perf_event_data"},
}

// CtxTypeFor returns the context struct name for a program section, or "".
func CtxTypeFor(section string) string {
	for _, p := range ctxPrefixes {
		if strings.HasPrefix(section, p.prefix) {
			return p.typ
		}
	}
	return ""
}

// ctxStruct finds the named struct in the object's BTF, falling back to the
// running kernel's BTF (/sys/kernel/btf/vmlinux, readable without root).
func (a *Annotator) ctxStruct(name string) *btf.Struct {
	if name == "" {
		return nil
	}
	var st *btf.Struct
	if a.obj.BTF != nil && a.obj.BTF.TypeByName(name, &st) == nil {
		return st
	}
	if !a.kTried {
		a.kTried = true
		a.kernel, _ = btf.LoadKernelSpec()
	}
	if a.kernel != nil && a.kernel.TypeByName(name, &st) == nil {
		return st
	}
	return nil
}

// fieldAt names the member of st that covers bytes [off, off+size), e.g.
// "ifindex", "cb[2]" or "remote_ip6[1]".
func fieldAt(st *btf.Struct, off, size int) string {
	name, ok := memberAt(st.Members, off, size)
	if !ok {
		return fmt.Sprintf("?%+#x", off)
	}
	return name
}

func memberAt(members []btf.Member, off, size int) (string, bool) {
	for _, m := range members {
		mo := int(m.Offset.Bytes())
		msize, err := btf.Sizeof(m.Type)
		if err != nil || off < mo || off >= mo+msize {
			continue
		}
		rel := off - mo
		switch t := btf.UnderlyingType(m.Type).(type) {
		case *btf.Array:
			esize, err := btf.Sizeof(t.Type)
			if err != nil || esize == 0 {
				break
			}
			name := fmt.Sprintf("%s[%d]", m.Name, rel/esize)
			if rel%esize != 0 || size != esize {
				name += fmt.Sprintf(" (bytes %d..%d)", rel%esize, rel%esize+size-1)
			}
			return name, true
		case *btf.Struct:
			if inner, ok := memberAt(t.Members, rel, size); ok {
				return join(m.Name, inner), true
			}
		case *btf.Union:
			if inner, ok := memberAt(t.Members, rel, size); ok {
				return join(m.Name, inner), true
			}
		}
		name := m.Name
		if rel != 0 || size != msize {
			name += fmt.Sprintf(" (bytes %d..%d of %d)", rel, rel+size-1, msize)
		}
		return name, true
	}
	return "", false
}

func join(outer, inner string) string {
	if outer == "" {
		return inner
	}
	return outer + "." + inner
}

// ctxDataflow works out, for every instruction of fn, which registers hold
// the context pointer when the instruction runs (bit n = rn).
//
// Only a program's entry function knows r1 is the context; other functions
// start with nothing. A register keeps the context through plain register
// moves and loses it on any other write; calls wipe r0-r5. At a join, a
// register holds the context only if it does on every incoming path.
func ctxDataflow(sec *object.Section, fn *object.Func) map[int]uint16 {
	const all = uint16(0x7ff)

	// Map slot index -> position in sec.Insns for this function.
	pos := map[int]int{}
	for i, s := range sec.Insns {
		if s.Index >= fn.Start && s.Index < fn.End {
			pos[s.Index] = i
		}
	}
	in := map[int]uint16{}
	seen := map[int]bool{}

	entry := uint16(0)
	if sec.IsProgram() && (fn.Global || fn.Start == 0) {
		entry = 1 << 1
	}
	in[fn.Start], seen[fn.Start] = entry, true
	work := []int{fn.Start}

	for len(work) > 0 {
		idx := work[len(work)-1]
		work = work[:len(work)-1]
		p, ok := pos[idx]
		if !ok {
			continue
		}
		s := sec.Insns[p]
		state := in[idx]

		out := state &^ s.Insn.Clobbers()
		if s.Insn.IsMovReg() && state&(1<<s.Insn.Src) != 0 {
			out |= 1 << s.Insn.Dst
		}

		var succ []int
		next := idx + s.Insn.Slots()
		switch {
		case s.Insn.IsExit():
		case s.Insn.IsUncondJump():
			succ = []int{s.Insn.JumpTarget(idx)}
		case s.Insn.IsJump():
			succ = []int{next, s.Insn.JumpTarget(idx)}
		default:
			succ = []int{next}
		}
		for _, t := range succ {
			if _, inFn := pos[t]; !inFn {
				continue
			}
			old, was := in[t], seen[t]
			nw := out
			if was {
				nw = old & out
			}
			if !was || nw != old {
				in[t], seen[t] = nw, true
				work = append(work, t)
			}
		}
	}
	for k := range in {
		in[k] &= all
	}
	return in
}
