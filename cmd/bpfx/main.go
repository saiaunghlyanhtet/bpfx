// Command bpfx explains BPF object files instruction by instruction.
package main

import (
	"encoding/hex"
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/saiaunghlyanhtet/bpfx/internal/disasm"
	"github.com/saiaunghlyanhtet/bpfx/internal/insn"
	"github.com/saiaunghlyanhtet/bpfx/internal/object"
)

func main() {
	if err := rootCmd().Execute(); err != nil {
		os.Exit(1)
	}
}

func rootCmd() *cobra.Command {
	root := &cobra.Command{
		Use:           "bpfx",
		Short:         "Explain BPF object files instruction by instruction",
		SilenceUsage:  true,
		SilenceErrors: false,
	}
	root.AddCommand(disCmd(), decodeCmd())
	return root
}

func disCmd() *cobra.Command {
	var opt disasm.Options
	var brief, noRaw, noSource bool
	cmd := &cobra.Command{
		Use:   "dis <object.o>",
		Short: "Disassemble with opcode fields, helper names, call targets, maps and ctx fields",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			obj, err := object.Open(args[0])
			if err != nil {
				return err
			}
			opt.Fields, opt.Raw, opt.Source = !brief, !noRaw, !noSource
			return disasm.Write(cmd.OutOrStdout(), obj, opt)
		},
	}
	f := cmd.Flags()
	f.StringVarP(&opt.Section, "section", "s", "", "only this section, e.g. netkit/peer")
	f.StringVarP(&opt.Func, "func", "f", "", "only this function")
	f.BoolVarP(&brief, "brief", "b", false, "leave out the opcode bit-field lines")
	f.BoolVar(&noRaw, "no-raw", false, "leave out the raw bytes")
	f.BoolVar(&noSource, "no-source", false, "leave out source lines")
	return cmd
}

func decodeCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "decode <hex bytes>...",
		Short: "Decode raw instruction bytes, e.g. bpfx decode bf 26 00 00 00 00 00 00",
		Long: `Decode raw instruction bytes. Bytes may be given in any grouping:
  bpfx decode bf 26 00 00 00 00 00 00
  bpfx decode bf26000000000000 7b2af0ff00000000
  bpfx decode 0xbf 0x26 0 0 0 0 0 0`,
		Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			b, err := parseHex(args)
			if err != nil {
				return err
			}
			w := cmd.OutOrStdout()
			for off := 0; off < len(b); {
				in, err := insn.Decode(b[off:])
				if err != nil {
					return fmt.Errorf("at byte %d: %w", off, err)
				}
				fmt.Fprintf(w, "% x\n  %s\n  %s\n", in.Raw, in.String(), in.Explain())
				off += len(in.Raw)
			}
			return nil
		},
	}
}

// parseHex accepts bytes as separate args ("bf", "0x26", "0") or runs of hex
// digits ("bf26000000000000").
func parseHex(args []string) ([]byte, error) {
	var digits strings.Builder
	for _, a := range strings.Fields(strings.Join(args, " ")) {
		a = strings.TrimPrefix(strings.ToLower(a), "0x")
		a = strings.Trim(a, ",[]")
		if len(a)%2 == 1 {
			a = "0" + a
		}
		digits.WriteString(a)
	}
	return hex.DecodeString(digits.String())
}
