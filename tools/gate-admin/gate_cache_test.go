package main

import (
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReloadClearsCacheOnlyAfterGateCommits(t *testing.T) {
	for _, tc := range []struct {
		name, gateError string
		cacheFails      bool
	}{
		{name: "committed"},
		{name: "gate failed", gateError: "route installation failed"},
		{name: "cache failed", cacheFails: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			// Keep the Unix socket path below the platform limit.
			socketDir, err := os.MkdirTemp("", "gate-cache-")
			if err != nil {
				t.Fatal(err)
			}
			defer os.RemoveAll(socketDir)
			path := filepath.Join(socketDir, "state")
			ln, err := net.Listen("unix", path+".reload")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			go func() {
				conn, err := ln.Accept()
				if err == nil {
					defer conn.Close()
					json.NewEncoder(conn).Encode(map[string]string{"error": tc.gateError})
				}
			}()
			config := filepath.Join(dir, "gate.json")
			data, _ := json.Marshal(map[string]string{"state_socket": path})
			if err := os.WriteFile(config, data, 0o600); err != nil {
				t.Fatal(err)
			}
			gate := filepath.Join(dir, "gate")
			if err := os.WriteFile(gate, []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
				t.Fatal(err)
			}
			commands := filepath.Join(dir, "commands")
			t.Setenv("CACHE_TEST_COMMANDS", commands)
			t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
			code := "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$CACHE_TEST_COMMANDS\"\n"
			if tc.cacheFails {
				code += "exit 1\n"
			}
			if err := os.WriteFile(filepath.Join(dir, "systemctl"), []byte(code), 0o700); err != nil {
				t.Fatal(err)
			}
			sys := &realAdminSystem{opts: AdminOptions{Config: config}, binary: gate}
			restarted, err := sys.reload()
			if restarted || (err != nil) != (tc.gateError != "" || tc.cacheFails) {
				t.Fatalf("restarted=%v err=%v", restarted, err)
			}
			calls, _ := os.ReadFile(commands)
			if tc.gateError != "" {
				if len(calls) != 0 {
					t.Fatalf("cleared cache before Gate committed: %s", calls)
				}
			} else if string(calls) != "reload vpp-router-dnsmasq.service\n" {
				t.Fatalf("cache reload commands: %s", calls)
			}
			if tc.cacheFails && !strings.Contains(err.Error(), "clear DNS cache") {
				t.Fatal(err)
			}
		})
	}
}
