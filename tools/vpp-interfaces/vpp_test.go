package main

import (
	"slices"
	"testing"

	"go.fd.io/govpp/api"
	"go.fd.io/govpp/binapi/vlib"
)

type hairpinChannel struct {
	api.Channel
	commands []string
	replies  []vlib.CliInbandReply
}

func (c *hairpinChannel) SendRequest(msg api.Message) api.RequestCtx {
	c.commands = append(c.commands, msg.(*vlib.CliInband).Cmd)
	return c
}

func (c *hairpinChannel) ReceiveReply(msg api.Message) error {
	*msg.(*vlib.CliInbandReply) = c.replies[0]
	c.replies = c.replies[1:]
	return nil
}

func TestReadHairpin(t *testing.T) {
	for _, mode := range []natMode{natEI, natED} {
		command := "show nat44 " + mode.word() + "hairpinning interfaces"
		t.Run(string(mode), func(t *testing.T) {
			for _, test := range []struct {
				name string
				list vlib.CliInbandReply
			}{
				{"missing", vlib.CliInbandReply{Reply: "show nat44 " + mode.word() + "interfaces\n"}},
				{"different command", vlib.CliInbandReply{Reply: command + " detail\n"}},
				{"failed list", vlib.CliInbandReply{Retval: -1}},
			} {
				t.Run(test.name, func(t *testing.T) {
					ch := &hairpinChannel{}
					for range 2 {
						ch.replies = []vlib.CliInbandReply{test.list}
						if supported, on := readHairpin(ch, mode); supported || on != nil {
							t.Fatalf("unsupported hairpin: %v, %v", supported, on)
						}
					}
					if !slices.Equal(ch.commands, []string{"show cli", "show cli"}) {
						t.Fatalf("probed unsupported command: %v", ch.commands)
					}
				})
			}
			ch := &hairpinChannel{replies: []vlib.CliInbandReply{
				{Reply: "show cli\n  " + command + "  \n"},
				{Reply: "loop0\neth0.200\n"},
			}}
			supported, on := readHairpin(ch, mode)
			if !supported || len(on) != 2 || !on["loop0"] || !on["eth0.200"] {
				t.Fatalf("hairpin state: %v, %v", supported, on)
			}
			if !slices.Equal(ch.commands, []string{"show cli", command}) {
				t.Fatalf("commands: %v", ch.commands)
			}
		})
	}
}
