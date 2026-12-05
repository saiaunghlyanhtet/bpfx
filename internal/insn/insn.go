// Package insn decodes raw eBPF instructions into their bit fields and prints
// them in the same syntax llvm-objdump uses.
//
// The encoding follows RFC 9669 (BPF Instruction Set Architecture). Every
// instruction is 8 bytes:
//
//	opcode:8 | src_reg:4 dst_reg:4 | off:16 | imm:32
//
// except the 64-bit immediate load (opcode 0x18), which takes two slots.
package insn

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

// Size of one instruction slot in bytes.
const SlotSize = 8

// Class is the low 3 bits of the opcode.
type Class uint8

const (
	ClassLD    Class = 0x00
	ClassLDX   Class = 0x01
	ClassST    Class = 0x02
	ClassSTX   Class = 0x03
	ClassALU   Class = 0x04
	ClassJMP   Class = 0x05
	ClassJMP32 Class = 0x06
	ClassALU64 Class = 0x07
)

var classNames = [8]string{"LD", "LDX", "ST", "STX", "ALU", "JMP", "JMP32", "ALU64"}

func (c Class) String() string { return classNames[c&7] }

// IsLoadStore reports whether the opcode uses the mode|size|class layout.
// Bit 2 of the class is 0 for LD, LDX, ST and STX.
func (c Class) IsLoadStore() bool { return c&0x04 == 0 }

// Source is bit 3 of an arithmetic or jump opcode.
const (
	SrcK = 0x00 // operand is imm
	SrcX = 0x08 // operand is src_reg
)

// Size is bits 3-4 of a load/store opcode.
const (
	SizeW  = 0x00
	SizeH  = 0x08
	SizeB  = 0x10
	SizeDW = 0x18
)

// Mode is bits 5-7 of a load/store opcode.
const (
	ModeIMM    = 0x00
	ModeABS    = 0x20
	ModeIND    = 0x40
	ModeMEM    = 0x60
	ModeMEMSX  = 0x80
	ModeATOMIC = 0xc0
)

// ALU operations (bits 4-7).
const (
	OpADD  = 0x00
	OpSUB  = 0x10
	OpMUL  = 0x20
	OpDIV  = 0x30
	OpOR   = 0x40
	OpAND  = 0x50
	OpLSH  = 0x60
	OpRSH  = 0x70
	OpNEG  = 0x80
	OpMOD  = 0x90
	OpXOR  = 0xa0
	OpMOV  = 0xb0
	OpARSH = 0xc0
	OpEND  = 0xd0
)

// Jump operations (bits 4-7).
const (
	OpJA    = 0x00
	OpJEQ   = 0x10
	OpJGT   = 0x20
	OpJGE   = 0x30
	OpJSET  = 0x40
	OpJNE   = 0x50
	OpJSGT  = 0x60
	OpJSGE  = 0x70
	OpCALL  = 0x80
	OpEXIT  = 0x90
	OpJLT   = 0xa0
	OpJLE   = 0xb0
	OpJSLT  = 0xc0
	OpJSLE  = 0xd0
	OpJCOND = 0xe0
)

// Atomic operations, carried in imm.
const (
	AtomicFetch     = 0x01
	AtomicXCHG      = 0xe0 | AtomicFetch
	AtomicCMPXCHG   = 0xf0 | AtomicFetch
	AtomicLoadAcq   = 0x100
	AtomicStoreRel  = 0x110
	atomicArithMask = 0xf0
)

// src_reg values that change the meaning of call and ld_imm64.
const (
	PseudoCall      = 1 // call: BPF-to-BPF call, imm is relative
	PseudoKfuncCall = 2 // call: kernel function, imm is a BTF ID

	PseudoMapFD       = 1
	PseudoMapValue    = 2
	PseudoBTFID       = 3
	PseudoFunc        = 4
	PseudoMapIdx      = 5
	PseudoMapIdxValue = 6
)

var aluNames = map[uint8]string{
	OpADD: "ADD", OpSUB: "SUB", OpMUL: "MUL", OpDIV: "DIV", OpOR: "OR",
	OpAND: "AND", OpLSH: "LSH", OpRSH: "RSH", OpNEG: "NEG", OpMOD: "MOD",
	OpXOR: "XOR", OpMOV: "MOV", OpARSH: "ARSH", OpEND: "END",
}

var jmpNames = map[uint8]string{
	OpJA: "JA", OpJEQ: "JEQ", OpJGT: "JGT", OpJGE: "JGE", OpJSET: "JSET",
	OpJNE: "JNE", OpJSGT: "JSGT", OpJSGE: "JSGE", OpCALL: "CALL",
	OpEXIT: "EXIT", OpJLT: "JLT", OpJLE: "JLE", OpJSLT: "JSLT",
	OpJSLE: "JSLE", OpJCOND: "JCOND",
}

var sizeNames = map[uint8]string{SizeW: "W", SizeH: "H", SizeB: "B", SizeDW: "DW"}

var sizeBytes = map[uint8]int{SizeW: 4, SizeH: 2, SizeB: 1, SizeDW: 8}

var modeNames = map[uint8]string{
	ModeIMM: "IMM", ModeABS: "ABS", ModeIND: "IND", ModeMEM: "MEM",
	ModeMEMSX: "MEMSX", ModeATOMIC: "ATOMIC",
}

// Insn is one decoded instruction.
type Insn struct {
	Raw    []byte // 8 bytes, or 16 for ld_imm64
	Opcode uint8
	Dst    uint8
	Src    uint8
	Off    int16
	Imm    int32
	// Imm64 is the full constant of a ld_imm64 (both halves joined).
	Imm64 int64
}

// ErrShort is returned when fewer bytes remain than the instruction needs.
var ErrShort = errors.New("truncated instruction")

// Decode reads one instruction from b, which is in little-endian byte order.
func Decode(b []byte) (Insn, error) {
	if len(b) < SlotSize {
		return Insn{}, ErrShort
	}
	in := Insn{
		Raw:    b[:SlotSize],
		Opcode: b[0],
		Dst:    b[1] & 0x0f,
		Src:    b[1] >> 4,
		Off:    int16(binary.LittleEndian.Uint16(b[2:4])),
		Imm:    int32(binary.LittleEndian.Uint32(b[4:8])),
	}
	if in.IsWide() {
		if len(b) < 2*SlotSize {
			return Insn{}, ErrShort
		}
		in.Raw = b[:2*SlotSize]
		hi := binary.LittleEndian.Uint32(b[12:16])
		in.Imm64 = int64(uint64(hi)<<32 | uint64(uint32(in.Imm)))
	}
	return in, nil
}

// Slots is how many 8-byte slots the instruction occupies (1 or 2).
func (in Insn) Slots() int { return len(in.Raw) / SlotSize }

// IsWide reports whether this is the 16-byte ld_imm64.
func (in Insn) IsWide() bool { return in.Opcode == uint8(ClassLD)|SizeDW|ModeIMM }

func (in Insn) Class() Class { return Class(in.Opcode & 0x07) }
func (in Insn) op() uint8    { return in.Opcode & 0xf0 }
func (in Insn) srcBit() uint8 {
	return in.Opcode & 0x08
}
func (in Insn) size() uint8 { return in.Opcode & 0x18 }
func (in Insn) mode() uint8 { return in.Opcode & 0xe0 }

// IsJump reports a conditional or unconditional jump (not call, exit).
func (in Insn) IsJump() bool {
	c := in.Class()
	if c != ClassJMP && c != ClassJMP32 {
		return false
	}
	return in.op() != OpCALL && in.op() != OpEXIT
}

// IsUncondJump reports goto/gotol, after which control never falls through.
func (in Insn) IsUncondJump() bool { return in.IsJump() && in.op() == OpJA }

// IsCall reports any call (helper, BPF function or kfunc).
func (in Insn) IsCall() bool { return in.Class() == ClassJMP && in.op() == OpCALL }

// IsExit reports the exit instruction.
func (in Insn) IsExit() bool { return in.Class() == ClassJMP && in.op() == OpEXIT }

// JumpTarget returns the absolute slot index a jump at pc lands on.
// gotol (JMP32|JA) carries its distance in imm instead of off.
func (in Insn) JumpTarget(pc int) int {
	if in.Class() == ClassJMP32 && in.op() == OpJA {
		return pc + 1 + int(in.Imm)
	}
	return pc + 1 + int(in.Off)
}

// CallTarget returns the slot a BPF-to-BPF call at pc lands on, in the same
// section, when no relocation applies.
func (in Insn) CallTarget(pc int) int { return pc + 1 + int(in.Imm) }

// IsMemAccess reports a MEM-mode load or store, and whether it is a load.
func (in Insn) IsMemAccess() (ok, load bool) {
	switch in.Class() {
	case ClassLDX:
		return in.mode() == ModeMEM || in.mode() == ModeMEMSX, true
	case ClassST, ClassSTX:
		return in.mode() == ModeMEM, false
	}
	return false, false
}

// AccessSize is the width in bytes of a load or store.
func (in Insn) AccessSize() int { return sizeBytes[in.size()] }

// WritesDst reports whether the instruction changes dst_reg.
func (in Insn) WritesDst() bool {
	switch in.Class() {
	case ClassALU, ClassALU64, ClassLDX:
		return true
	case ClassLD:
		return true
	case ClassSTX:
		// Fetching atomics write their old value back to src, cmpxchg to r0;
		// reported through Clobbers.
		return false
	}
	return false
}

// Clobbers returns the registers this instruction writes, as a bit set
// (bit n = rn). Calls clobber r0-r5.
func (in Insn) Clobbers() uint16 {
	switch {
	case in.IsCall():
		return 0x3f
	case in.Class() == ClassSTX && in.mode() == ModeATOMIC:
		switch {
		case in.Imm == AtomicCMPXCHG:
			return 1
		case in.Imm&AtomicFetch != 0 || in.Imm == AtomicLoadAcq:
			return 1 << in.Src
		}
		return 0
	case in.Class() == ClassLD && (in.mode() == ModeABS || in.mode() == ModeIND):
		return 0x3f // legacy packet loads behave like a call
	case in.WritesDst():
		return 1 << in.Dst
	}
	return 0
}

// IsMovReg reports "rD = rS" (64-bit register move, no sign extension).
func (in Insn) IsMovReg() bool {
	return in.Class() == ClassALU64 && in.op() == OpMOV && in.srcBit() == SrcX && in.Off == 0
}

// Field is one named part of the opcode byte.
type Field struct {
	Name  string // "class", "op", "source", "size", "mode"
	Bits  string // the field's bits, e.g. "011"
	Value uint8  // the value in place, e.g. 0x60
	Label string // e.g. "MEM"
}

// Fields splits the opcode byte into its named parts, high bits first.
func (in Insn) Fields() []Field {
	op := in.Opcode
	cls := Class(op & 0x07)
	clsField := Field{"class", fmt.Sprintf("%03b", op&0x07), op & 0x07, cls.String()}
	if cls.IsLoadStore() {
		size := op & 0x18
		mode := op & 0xe0
		return []Field{
			{"mode", fmt.Sprintf("%03b", mode>>5), mode, nameOr(modeNames, mode)},
			{"size", fmt.Sprintf("%02b", size>>3), size, fmt.Sprintf("%s(%d)", sizeNames[size], sizeBytes[size])},
			clsField,
		}
	}
	names := aluNames
	if cls == ClassJMP || cls == ClassJMP32 {
		names = jmpNames
	}
	src := "K"
	if op&0x08 != 0 {
		src = "X"
	}
	return []Field{
		{"op", fmt.Sprintf("%04b", op>>4), op & 0xf0, nameOr(names, op&0xf0)},
		{"source", fmt.Sprintf("%01b", (op>>3)&1), op & 0x08, src},
		clsField,
	}
}

// decHex prints small values in decimal and larger ones in both bases.
func decHex(v int64) string {
	if v > -10 && v < 10 {
		return fmt.Sprintf("%d", v)
	}
	return fmt.Sprintf("%d(%s)", v, hex(v))
}

func nameOr(m map[uint8]string, v uint8) string {
	if s, ok := m[v]; ok {
		return s
	}
	return fmt.Sprintf("?%#02x", v)
}

// Explain describes the opcode bits and the other fields on one line, e.g.
//
//	0x61 = 011 00 001  mode=MEM(0x60) size=W(4)(0x00) class=LDX(0x01) | dst=r4 src=r1 off=+80 imm=0
func (in Insn) Explain() string {
	var bits, parts []string
	for _, f := range in.Fields() {
		bits = append(bits, f.Bits)
		parts = append(parts, fmt.Sprintf("%s=%s(%#02x)", f.Name, f.Label, f.Value))
	}
	s := fmt.Sprintf("0x%02x = %s  %s | dst=r%d src=r%d off=%+d imm=%s",
		in.Opcode, strings.Join(bits, " "), strings.Join(parts, " "),
		in.Dst, in.Src, in.Off, decHex(int64(in.Imm)))
	if in.IsWide() {
		s += fmt.Sprintf(" imm64=%#x", uint64(in.Imm64))
	}
	if note := in.subKind(); note != "" {
		s += " (" + note + ")"
	}
	return s
}

// subKind names what src_reg selects for call and ld_imm64, and what imm
// selects for atomics.
func (in Insn) subKind() string {
	switch {
	case in.IsCall():
		switch in.Src {
		case 0:
			return "src=0: helper call by ID"
		case PseudoCall:
			return "src=1: BPF_PSEUDO_CALL, BPF-to-BPF call"
		case PseudoKfuncCall:
			return "src=2: BPF_PSEUDO_KFUNC_CALL, imm is a BTF ID"
		}
	case in.IsWide():
		switch in.Src {
		case 0:
			return "src=0: plain constant (or relocation)"
		case PseudoMapFD:
			return "src=1: BPF_PSEUDO_MAP_FD"
		case PseudoMapValue:
			return "src=2: BPF_PSEUDO_MAP_VALUE"
		case PseudoBTFID:
			return "src=3: BPF_PSEUDO_BTF_ID"
		case PseudoFunc:
			return "src=4: BPF_PSEUDO_FUNC"
		case PseudoMapIdx:
			return "src=5: BPF_PSEUDO_MAP_IDX"
		case PseudoMapIdxValue:
			return "src=6: BPF_PSEUDO_MAP_IDX_VALUE"
		}
	case in.Class() == ClassSTX && in.mode() == ModeATOMIC:
		return "atomic imm: " + atomicName(in.Imm)
	case (in.Class() == ClassALU || in.Class() == ClassALU64) && in.Off != 0:
		switch in.op() {
		case OpDIV, OpMOD:
			return "off=1: signed"
		case OpMOV:
			return fmt.Sprintf("off=%d: sign-extend from %d bits", in.Off, in.Off)
		}
	}
	return ""
}

func atomicName(imm int32) string {
	switch imm {
	case AtomicXCHG:
		return "XCHG"
	case AtomicCMPXCHG:
		return "CMPXCHG"
	case AtomicLoadAcq:
		return "LOAD_ACQ"
	case AtomicStoreRel:
		return "STORE_REL"
	}
	name := nameOr(aluNames, uint8(imm&atomicArithMask))
	if imm&AtomicFetch != 0 {
		name += "|FETCH"
	}
	return name
}
