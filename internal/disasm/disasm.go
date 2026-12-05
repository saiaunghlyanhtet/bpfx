// Package disasm prints an annotated disassembly of a BPF object.
package disasm

import (
	"fmt"
	"io"
	"strings"

	"github.com/saiaunghlyanhtet/bpfx/internal/annotate"
	"github.com/saiaunghlyanhtet/bpfx/internal/insn"
	"github.com/saiaunghlyanhtet/bpfx/internal/object"
)

// Options select what is printed.
type Options struct {
	Section string // only this section ("" = all)
	Func    string // only this function ("" = all)
	Fields  bool   // print the opcode bit-field line under each instruction
	Raw     bool   // print the raw bytes
	Source  bool   // print source lines from BTF line info
}

// Write prints obj to w.
func Write(w io.Writer, obj *object.Object, opt Options) error {
	an := annotate.New(obj)
	found := false
	for _, sec := range obj.Sections {
		if opt.Section != "" && sec.Name != opt.Section {
			continue
		}
		res := an.Annotate(sec)
		if !writeSection(w, sec, res, opt) && opt.Func != "" {
			continue
		}
		found = true
	}
	if !found {
		switch {
		case opt.Func != "":
			return fmt.Errorf("no function %q", opt.Func)
		case opt.Section != "":
			return fmt.Errorf("no executable section %q", opt.Section)
		}
	}
	return nil
}

func writeSection(w io.Writer, sec *object.Section, res *annotate.Section, opt Options) bool {
	printed := false
	header := func() {
		if printed {
			return
		}
		printed = true
		ctx := ""
		if res.CtxType != "" {
			ctx = fmt.Sprintf("  (r1 = struct %s *ctx)", res.CtxType)
		}
		fmt.Fprintf(w, "\nsection %s%s\n", sec.Name, ctx)
	}

	var cur *object.Func
	lastLine := ""
	for _, s := range sec.Insns {
		fn := sec.FuncAt(s.Index)
		if opt.Func != "" && (fn == nil || fn.Name != opt.Func) {
			continue
		}
		header()
		if fn != nil && fn != cur {
			cur = fn
			scope := "static"
			if fn.Global {
				scope = "global"
			}
			fmt.Fprintf(w, "\n%s  [%s, slots %d..%d, %d bytes]\n", fn.Name, scope, fn.Start, fn.End-1, (fn.End-fn.Start)*insn.SlotSize)
		}
		if res.Targets[s.Index] {
			fmt.Fprintf(w, "  L%d:\n", s.Index)
			lastLine = "" // a label starts a new block: show its source again
		}
		if opt.Source && s.Line != nil {
			// Line info often repeats one line with a different column;
			// print it once per run.
			line := fmt.Sprintf("    ; %s:%d  %s", baseName(s.Line.FileName()), s.Line.LineNumber(), strings.TrimSpace(s.Line.Line()))
			if line != lastLine {
				fmt.Fprintln(w, line)
				lastLine = line
			}
		}
		writeInsn(w, s, res.Notes[s.Index], opt)
	}
	return printed
}

func writeInsn(w io.Writer, s object.Slot, notes []string, opt Options) {
	var b strings.Builder
	fmt.Fprintf(&b, "%8d:  ", s.Index)
	if opt.Raw {
		fmt.Fprintf(&b, "%-25s", fmt.Sprintf("% x", s.Insn.Raw[:insn.SlotSize]))
	}
	text := s.Insn.String()
	if len(notes) > 0 {
		fmt.Fprintf(&b, "%-36s ; %s", text, strings.Join(notes, "; "))
	} else {
		b.WriteString(text)
	}
	fmt.Fprintln(w, strings.TrimRight(b.String(), " "))
	// ld_imm64's second slot: imm holds the upper 32 bits, the rest is 0.
	if opt.Raw && s.Insn.Slots() == 2 {
		fmt.Fprintf(w, "%8d:  % x  (2nd slot: upper 32 bits of imm64)\n", s.Index+1, s.Insn.Raw[insn.SlotSize:])
	}
	if opt.Fields {
		fmt.Fprintf(w, "%11s%s\n", "", s.Insn.Explain())
	}
}

func baseName(p string) string {
	if i := strings.LastIndexByte(p, '/'); i >= 0 {
		return p[i+1:]
	}
	return p
}
