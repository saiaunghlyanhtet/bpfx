// Package annotate turns the numbers in a BPF instruction back into names:
// helper IDs, jump and call targets, map references and context fields.
// Everything is worked out offline from the object file.
package annotate

import (
	"fmt"
	"strings"
	"unicode"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"

	"github.com/saiaunghlyanhtet/bpfx/internal/insn"
	"github.com/saiaunghlyanhtet/bpfx/internal/object"
)

// Annotator holds per-object state shared by all sections.
type Annotator struct {
	obj    *object.Object
	kernel *btf.Spec // lazily loaded vmlinux BTF, fallback for ctx types
	kTried bool
}

// New returns an annotator for obj.
func New(obj *object.Object) *Annotator { return &Annotator{obj: obj} }

// Section is the result of annotating one section.
type Section struct {
	// CtxType is the context struct the section's programs receive in r1,
	// e.g. "__sk_buff", or "" when unknown.
	CtxType string
	// Notes holds the annotations for each instruction, keyed by slot index.
	Notes map[int][]string
	// Targets holds every slot some jump lands on, for printing labels.
	Targets map[int]bool
}

// Annotate works out the notes for every instruction in sec.
func (a *Annotator) Annotate(sec *object.Section) *Section {
	out := &Section{Notes: map[int][]string{}, Targets: map[int]bool{}}
	note := func(idx int, format string, args ...any) {
		out.Notes[idx] = append(out.Notes[idx], fmt.Sprintf(format, args...))
	}

	var ctx *btf.Struct
	if sec.IsProgram() {
		out.CtxType = CtxTypeFor(sec.Name)
		ctx = a.ctxStruct(out.CtxType)
	}
	ctxRegs := map[int]uint16{}
	if ctx != nil {
		for _, fn := range sec.Funcs {
			for k, v := range ctxDataflow(sec, fn) {
				ctxRegs[k] = v
			}
		}
	}

	for _, s := range sec.Insns {
		in, idx := s.Insn, s.Index
		switch {
		case in.IsJump():
			t := in.JumpTarget(idx)
			out.Targets[t] = true
			note(idx, "→ %d%s", t, a.funcSuffix(sec, idx, t))
		case in.IsCall():
			a.noteCall(sec, s, note)
		case in.IsWide():
			a.noteLoadImm64(sec, s, note)
		}
		if ok, load := in.IsMemAccess(); ok && ctx != nil {
			base := in.Src
			if !load {
				base = in.Dst
			}
			if ctxRegs[idx]&(1<<base) != 0 {
				verb := "read"
				if !load {
					verb = "write"
				}
				note(idx, "%s ctx->%s (struct %s +%#x)", verb, fieldAt(ctx, int(in.Off), in.AccessSize()), ctx.Name, in.Off)
			}
		}
	}
	return out
}

// funcSuffix names the function a jump target is in, when the jump leaves
// the current function (it should not, but the tool must not hide it).
func (a *Annotator) funcSuffix(sec *object.Section, from, to int) string {
	ff, tf := sec.FuncAt(from), sec.FuncAt(to)
	if tf != nil && ff != tf {
		return fmt.Sprintf(" (in %s!)", tf.Name)
	}
	return ""
}

func (a *Annotator) noteCall(sec *object.Section, s object.Slot, note func(int, string, ...any)) {
	in, idx := s.Insn, s.Index
	switch in.Src {
	case 0:
		note(idx, "helper %d: %s", in.Imm, HelperName(in.Imm))
	case insn.PseudoCall:
		target, tsec := in.CallTarget(idx), sec
		if r, ok := sec.Relocs[idx]; ok {
			// imm is relative to the start of the symbol's section; llvm
			// writes it as (target byte offset / 8) - 1 against the section
			// symbol, or -1 against a function symbol.
			tsec = a.obj.SectionByIndex(r.SymSect)
			target = int(r.SymValue/insn.SlotSize) + int(in.Imm) + 1
		}
		name := "?"
		if tsec != nil {
			if fn := tsec.FuncStarting(target); fn != nil {
				name = fn.Name
			} else if fn := tsec.FuncAt(target); fn != nil {
				name = fmt.Sprintf("%s+%d", fn.Name, target-fn.Start)
			}
			note(idx, "BPF call → %s (%s slot %d)", name, tsec.Name, target)
			return
		}
		note(idx, "BPF call → slot %d", target)
	case insn.PseudoKfuncCall:
		if r, ok := sec.Relocs[idx]; ok {
			note(idx, "kfunc %s", r.Symbol)
			return
		}
		note(idx, "kfunc, BTF ID %d", in.Imm)
	}
}

func (a *Annotator) noteLoadImm64(sec *object.Section, s object.Slot, note func(int, string, ...any)) {
	r, ok := sec.Relocs[s.Index]
	if !ok {
		return
	}
	if r.SymSect != 0 {
		if def := a.mapDef(r.Symbol); def != "" {
			note(s.Index, "map %s: %s", r.Symbol, def)
			return
		}
	}
	if s.Insn.Imm64 != 0 {
		note(s.Index, "&%s + %#x (filled in by the loader)", r.Symbol, s.Insn.Imm64)
		return
	}
	note(s.Index, "&%s (filled in by the loader)", r.Symbol)
}

// mapDef describes a BTF-defined map from the .maps section, e.g.
// "Hash, key __be32, value struct endpoint, max_entries 65536".
func (a *Annotator) mapDef(name string) string {
	if a.obj.BTF == nil {
		return ""
	}
	var ds *btf.Datasec
	if err := a.obj.BTF.TypeByName(".maps", &ds); err != nil {
		return ""
	}
	for _, v := range ds.Vars {
		vr, ok := v.Type.(*btf.Var)
		if !ok || vr.Name != name {
			continue
		}
		st, ok := btf.UnderlyingType(vr.Type).(*btf.Struct)
		if !ok {
			return ""
		}
		var parts []string
		for _, m := range st.Members {
			switch m.Name {
			case "type":
				if n, ok := uintMember(m); ok {
					parts = append([]string{ebpf.MapType(n).String()}, parts...)
				}
			case "max_entries", "map_flags":
				if n, ok := uintMember(m); ok {
					parts = append(parts, fmt.Sprintf("%s %d", m.Name, n))
				}
			case "pinning":
				if n, ok := uintMember(m); ok && n == 1 {
					parts = append(parts, "pinned by name")
				}
			case "key", "value":
				if p, ok := m.Type.(*btf.Pointer); ok {
					parts = append(parts, fmt.Sprintf("%s %s", m.Name, typeName(p.Target)))
				}
			case "key_size", "value_size":
				if n, ok := uintMember(m); ok {
					parts = append(parts, fmt.Sprintf("%s %d", m.Name, n))
				}
			}
		}
		return strings.Join(parts, ", ")
	}
	return ""
}

// uintMember decodes libbpf's __uint(name, n), which is "int (*name)[n]".
func uintMember(m btf.Member) (uint32, bool) {
	p, ok := m.Type.(*btf.Pointer)
	if !ok {
		return 0, false
	}
	arr, ok := p.Target.(*btf.Array)
	if !ok {
		return 0, false
	}
	return arr.Nelems, true
}

func typeName(t btf.Type) string {
	switch v := t.(type) {
	case *btf.Struct:
		return "struct " + v.Name
	case *btf.Union:
		return "union " + v.Name
	case *btf.Typedef:
		return v.Name
	case *btf.Int:
		return v.Name
	}
	if n := t.TypeName(); n != "" {
		return n
	}
	return fmt.Sprintf("%T", t)
}

// HelperName turns a helper ID into its C name, e.g. 26 -> bpf_skb_load_bytes.
func HelperName(id int32) string {
	s := asm.BuiltinFunc(id).String()
	if !strings.HasPrefix(s, "Fn") {
		return "unknown helper"
	}
	var b strings.Builder
	b.WriteString("bpf")
	for i, r := range s[2:] {
		if unicode.IsUpper(r) {
			b.WriteByte('_')
			b.WriteRune(unicode.ToLower(r))
			continue
		}
		if i == 0 {
			b.WriteByte('_')
		}
		b.WriteRune(r)
	}
	return b.String()
}
