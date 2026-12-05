package insn

import "fmt"

// String prints the instruction in llvm-objdump's syntax, without jump
// labels, so the output can be compared with llvm-objdump line by line.
func (in Insn) String() string {
	switch c := in.Class(); c {
	case ClassALU, ClassALU64:
		return in.fmtALU()
	case ClassJMP, ClassJMP32:
		return in.fmtJMP()
	case ClassLDX:
		return in.fmtLDX()
	case ClassST:
		return fmt.Sprintf("*(%s *)%s = %s", utype(in.size()), memRef(in.Dst, in.Off), hex(int64(in.Imm)))
	case ClassSTX:
		return in.fmtSTX()
	case ClassLD:
		return in.fmtLD()
	}
	return fmt.Sprintf("<unknown opcode %#02x>", in.Opcode)
}

// reg names a register as 64-bit (rN) or 32-bit (wN).
func reg(n uint8, wide bool) string {
	if wide {
		return fmt.Sprintf("r%d", n)
	}
	return fmt.Sprintf("w%d", n)
}

// hex prints a signed value the way llvm-objdump does: 0x5, -0x8.
func hex(v int64) string {
	if v < 0 {
		return fmt.Sprintf("-%#x", uint64(-v))
	}
	return fmt.Sprintf("%#x", uint64(v))
}

// rel prints a signed jump or call distance: +0x5, -0x17.
func rel(v int64) string {
	if v < 0 {
		return fmt.Sprintf("-%#x", uint64(-v))
	}
	return fmt.Sprintf("+%#x", uint64(v))
}

// addr prints "r1 + 0x8" or "r10 - 0x8".
func addr(base uint8, off int16) string {
	if off < 0 {
		return fmt.Sprintf("r%d - %#x", base, -int32(off))
	}
	return fmt.Sprintf("r%d + %#x", base, off)
}

func memRef(base uint8, off int16) string { return "(" + addr(base, off) + ")" }

func utype(size uint8) string {
	return map[uint8]string{SizeB: "u8", SizeH: "u16", SizeW: "u32", SizeDW: "u64"}[size]
}

func stype(size uint8) string {
	return map[uint8]string{SizeB: "s8", SizeH: "s16", SizeW: "s32", SizeDW: "s64"}[size]
}

var aluSym = map[uint8]string{
	OpADD: "+=", OpSUB: "-=", OpMUL: "*=", OpDIV: "/=", OpOR: "|=",
	OpAND: "&=", OpLSH: "<<=", OpRSH: ">>=", OpMOD: "%=", OpXOR: "^=",
	OpARSH: "s>>=",
}

func (in Insn) fmtALU() string {
	wide := in.Class() == ClassALU64
	d := reg(in.Dst, wide)
	operand := hex(int64(in.Imm))
	if in.srcBit() == SrcX {
		operand = reg(in.Src, wide)
	}
	switch in.op() {
	case OpMOV:
		if in.srcBit() == SrcX && in.Off != 0 {
			return fmt.Sprintf("%s = (s%d)%s", d, in.Off, reg(in.Src, wide))
		}
		return fmt.Sprintf("%s = %s", d, operand)
	case OpNEG:
		return fmt.Sprintf("%s = -%s", d, d)
	case OpEND:
		r := reg(in.Dst, true)
		switch {
		case wide:
			return fmt.Sprintf("%s = bswap%d %s", r, in.Imm, r)
		case in.srcBit() == SrcX:
			return fmt.Sprintf("%s = be%d %s", r, in.Imm, r)
		default:
			return fmt.Sprintf("%s = le%d %s", r, in.Imm, r)
		}
	case OpDIV, OpMOD:
		sym := aluSym[in.op()]
		if in.Off == 1 {
			sym = "s" + sym
		}
		return fmt.Sprintf("%s %s %s", d, sym, operand)
	}
	if sym, ok := aluSym[in.op()]; ok {
		return fmt.Sprintf("%s %s %s", d, sym, operand)
	}
	return fmt.Sprintf("<unknown ALU op %#02x>", in.Opcode)
}

var jmpSym = map[uint8]string{
	OpJEQ: "==", OpJGT: ">", OpJGE: ">=", OpJSET: "&", OpJNE: "!=",
	OpJSGT: "s>", OpJSGE: "s>=", OpJLT: "<", OpJLE: "<=", OpJSLT: "s<",
	OpJSLE: "s<=",
}

func (in Insn) fmtJMP() string {
	wide := in.Class() == ClassJMP
	switch in.op() {
	case OpJA:
		if !wide {
			return "gotol " + rel(int64(in.Imm))
		}
		return "goto " + rel(int64(in.Off))
	case OpCALL:
		return "call " + hex(int64(in.Imm))
	case OpEXIT:
		return "exit"
	case OpJCOND:
		return "may_goto " + rel(int64(in.Off))
	}
	sym, ok := jmpSym[in.op()]
	if !ok {
		return fmt.Sprintf("<unknown jump op %#02x>", in.Opcode)
	}
	operand := hex(int64(in.Imm))
	if in.srcBit() == SrcX {
		operand = reg(in.Src, wide)
	}
	return fmt.Sprintf("if %s %s %s goto %s", reg(in.Dst, wide), sym, operand, rel(int64(in.Off)))
}

func (in Insn) fmtLDX() string {
	if in.mode() == ModeMEMSX {
		return fmt.Sprintf("r%d = *(%s *)%s", in.Dst, stype(in.size()), memRef(in.Src, in.Off))
	}
	return fmt.Sprintf("%s = *(%s *)%s", reg(in.Dst, in.size() == SizeDW), utype(in.size()), memRef(in.Src, in.Off))
}

func (in Insn) fmtSTX() string {
	wide := in.size() == SizeDW
	ptr := fmt.Sprintf("*(%s *)%s", utype(in.size()), memRef(in.Dst, in.Off))
	if in.mode() != ModeATOMIC {
		return fmt.Sprintf("%s = %s", ptr, reg(in.Src, wide))
	}
	s := reg(in.Src, wide)
	suffix := "_64"
	if !wide {
		suffix = "32_32"
	}
	a := addr(in.Dst, in.Off)
	switch in.Imm {
	case AtomicXCHG:
		return fmt.Sprintf("%s = xchg%s(%s, %s)", s, suffix, a, s)
	case AtomicCMPXCHG:
		r0 := reg(0, wide)
		return fmt.Sprintf("%s = cmpxchg%s(%s, %s, %s)", r0, suffix, a, r0, s)
	case AtomicLoadAcq:
		return fmt.Sprintf("%s = load_acquire((%s *)%s)", reg(in.Dst, wide), utype(in.size()), memRef(in.Src, in.Off))
	case AtomicStoreRel:
		return fmt.Sprintf("store_release(%s, %s)", ptr[1:], s)
	}
	op := uint8(in.Imm & atomicArithMask)
	if in.Imm&AtomicFetch != 0 {
		name := map[uint8]string{OpADD: "add", OpOR: "or", OpAND: "and", OpXOR: "xor"}[op]
		return fmt.Sprintf("%s = atomic_fetch_%s((%s *)%s, %s)", s, name, utype(in.size()), memRef(in.Dst, in.Off), s)
	}
	return fmt.Sprintf("lock %s %s %s", ptr, aluSym[op], s)
}

func (in Insn) fmtLD() string {
	switch in.mode() {
	case ModeIMM:
		if in.IsWide() {
			return fmt.Sprintf("r%d = %s ll", in.Dst, hex(in.Imm64))
		}
	case ModeABS:
		return fmt.Sprintf("r0 = *(%s *)skb[%s]", utype(in.size()), hex(int64(in.Imm)))
	case ModeIND:
		return fmt.Sprintf("r0 = *(%s *)skb[r%d + %s]", utype(in.size()), in.Src, hex(int64(in.Imm)))
	}
	return fmt.Sprintf("<unknown LD opcode %#02x>", in.Opcode)
}
