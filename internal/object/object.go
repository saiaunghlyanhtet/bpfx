// Package object reads a BPF ELF object (clang -target bpf output) as raw
// bytes: executable sections, function symbols, relocations and, when the
// object carries BTF, source line info and types.
//
// Instructions are decoded from the section bytes exactly as stored, so
// immediates and offsets are what the compiler wrote, before any loader
// rewrites them.
package object

import (
	"debug/elf"
	"encoding/binary"
	"errors"
	"fmt"
	"sort"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"

	"github.com/saiaunghlyanhtet/bpfx/internal/insn"
)

// Object is a loaded BPF ELF file.
type Object struct {
	Path     string
	Sections []*Section
	// BTF is the object's own type information, or nil.
	BTF *btf.Spec

	byIndex map[int]*Section // ELF section index -> section
}

// Section is one executable ELF section: a program section such as
// "netkit/peer", or ".text" holding BPF-to-BPF functions.
type Section struct {
	Name   string
	Index  int // ELF section index
	Insns  []Slot
	Funcs  []*Func       // sorted by Start
	Relocs map[int]Reloc // slot index -> relocation on that instruction
}

// Slot is a decoded instruction at a slot index in its section.
type Slot struct {
	Index int // slot number (byte offset / 8)
	Insn  insn.Insn
	// Line is the source line info that starts at this instruction, if any.
	Line *btf.Line
}

// Func is a function symbol inside a section.
type Func struct {
	Name   string
	Start  int // first slot
	End    int // one past the last slot
	Global bool
}

// Reloc is a relocation entry applied to one instruction.
type Reloc struct {
	Symbol   string
	SymType  elf.SymType
	SymValue uint64 // symbol value in bytes
	SymSect  int    // ELF section index the symbol is defined in
	Type     uint32 // R_BPF_*
}

// IsProgram reports whether the section holds a program entry point
// (anything but .text).
func (s *Section) IsProgram() bool { return s.Name != ".text" }

// FuncAt returns the function containing slot idx, or nil.
func (s *Section) FuncAt(idx int) *Func {
	i := sort.Search(len(s.Funcs), func(i int) bool { return s.Funcs[i].End > idx })
	if i < len(s.Funcs) && s.Funcs[i].Start <= idx {
		return s.Funcs[i]
	}
	return nil
}

// FuncStarting returns the function whose first slot is idx, or nil.
func (s *Section) FuncStarting(idx int) *Func {
	for _, f := range s.Funcs {
		if f.Start == idx {
			return f
		}
	}
	return nil
}

// SectionByIndex returns the executable section with the given ELF index.
func (o *Object) SectionByIndex(i int) *Section { return o.byIndex[i] }

// Open reads a BPF object file.
func Open(path string) (*Object, error) {
	f, err := elf.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	if f.Machine != elf.EM_BPF {
		return nil, fmt.Errorf("%s: not a BPF object (machine %v)", path, f.Machine)
	}
	if f.ByteOrder != binary.LittleEndian {
		return nil, fmt.Errorf("%s: big-endian BPF objects are not supported yet", path)
	}

	syms, err := f.Symbols()
	if err != nil && !errors.Is(err, elf.ErrNoSymbols) {
		return nil, fmt.Errorf("%s: reading symbols: %w", path, err)
	}

	o := &Object{Path: path, byIndex: map[int]*Section{}}
	for i, sh := range f.Sections {
		if sh.Type != elf.SHT_PROGBITS || sh.Flags&elf.SHF_EXECINSTR == 0 || sh.Size == 0 {
			continue
		}
		data, err := sh.Data()
		if err != nil {
			return nil, fmt.Errorf("%s: section %s: %w", path, sh.Name, err)
		}
		sec := &Section{Name: sh.Name, Index: i, Relocs: map[int]Reloc{}}
		for off := 0; off < len(data); {
			in, err := insn.Decode(data[off:])
			if err != nil {
				return nil, fmt.Errorf("%s: section %s at slot %d: %w", path, sh.Name, off/insn.SlotSize, err)
			}
			sec.Insns = append(sec.Insns, Slot{Index: off / insn.SlotSize, Insn: in})
			off += len(in.Raw)
		}
		for _, s := range syms {
			if int(s.Section) != i || elf.ST_TYPE(s.Info) != elf.STT_FUNC {
				continue
			}
			start := int(s.Value / insn.SlotSize)
			sec.Funcs = append(sec.Funcs, &Func{
				Name:   s.Name,
				Start:  start,
				End:    start + int(s.Size/insn.SlotSize),
				Global: elf.ST_BIND(s.Info) == elf.STB_GLOBAL,
			})
		}
		sort.Slice(sec.Funcs, func(a, b int) bool { return sec.Funcs[a].Start < sec.Funcs[b].Start })
		o.Sections = append(o.Sections, sec)
		o.byIndex[i] = sec
	}

	if err := o.readRelocs(f, syms); err != nil {
		return nil, err
	}

	// BTF and line info are optional: objects built without -g have neither.
	if spec, err := btf.LoadSpec(path); err == nil {
		o.BTF = spec
	}
	o.readLineInfo()
	return o, nil
}

// readRelocs parses the SHT_REL sections that apply to executable sections.
// debug/elf does not apply BPF relocations, so the entries are read raw:
// r_offset (8 bytes), r_info (8 bytes, symbol index in the high 32 bits).
func (o *Object) readRelocs(f *elf.File, syms []elf.Symbol) error {
	for _, sh := range f.Sections {
		if sh.Type != elf.SHT_REL {
			continue
		}
		sec := o.byIndex[int(sh.Info)]
		if sec == nil {
			continue
		}
		data, err := sh.Data()
		if err != nil {
			return fmt.Errorf("%s: %s: %w", o.Path, sh.Name, err)
		}
		for off := 0; off+16 <= len(data); off += 16 {
			rOff := binary.LittleEndian.Uint64(data[off:])
			rInfo := binary.LittleEndian.Uint64(data[off+8:])
			symIdx := int(rInfo >> 32)
			if symIdx == 0 || symIdx > len(syms) {
				continue
			}
			s := syms[symIdx-1] // Symbols() leaves out the null symbol 0
			name := s.Name
			if elf.ST_TYPE(s.Info) == elf.STT_SECTION && int(s.Section) < len(f.Sections) {
				name = f.Sections[s.Section].Name
			}
			sec.Relocs[int(rOff/insn.SlotSize)] = Reloc{
				Symbol:   name,
				SymType:  elf.ST_TYPE(s.Info),
				SymValue: s.Value,
				SymSect:  int(s.Section),
				Type:     uint32(rInfo),
			}
		}
	}
	return nil
}

// readLineInfo attaches BTF line info to slots. cilium/ebpf parses .BTF.ext
// per program, with the program's BPF-to-BPF functions appended after it, so
// each function is mapped back to its own section by symbol name.
func (o *Object) readLineInfo() {
	spec, err := ebpf.LoadCollectionSpec(o.Path)
	if err != nil {
		return
	}
	type key struct {
		fn  string
		off int
	}
	lines := map[key]*btf.Line{}
	for _, p := range spec.Programs {
		fn, off := "", 0
		for _, ins := range p.Instructions {
			if sym := ins.Symbol(); sym != "" {
				fn, off = sym, 0
			}
			if l, ok := ins.Source().(*btf.Line); ok && l != nil {
				lines[key{fn, off}] = l
			}
			off += int(ins.Width())
		}
	}
	for _, sec := range o.Sections {
		for i := range sec.Insns {
			s := &sec.Insns[i]
			if fn := sec.FuncAt(s.Index); fn != nil {
				s.Line = lines[key{fn.Name, s.Index - fn.Start}]
			}
		}
	}
}
