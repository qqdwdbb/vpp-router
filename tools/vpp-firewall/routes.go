package main

import (
	"encoding/json"
	"os"
	"slices"
	"strconv"
	"strings"
	"syscall"
)

// routesWriters are the programs whose file is trusted while they run.
var routesWriters = []string{"router-sync", "pd-sync"}

// routesFile is what vpp-router-sync writes when table 0's default routes change.
type routesFile struct {
	PID       int      `json:"pid"`
	CLISocket string   `json:"cli_socket"`
	CLIInode  uint64   `json:"cli_inode"`
	Default4  []string `json:"default4"`
	Default6  []string `json:"default6"`
}

// readRoutes returns the default-route interfaces vpp-router-sync read, when its file is
// current: the writer still runs, and VPP's CLI socket is the one it read through (VPP has
// not restarted since). Otherwise ok is false and VPP is asked directly.
func readRoutes(path string) (default4, default6 []string, ok bool) {
	if path == "" {
		return nil, nil, false
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, false
	}
	var r routesFile
	if json.Unmarshal(data, &r) != nil || r.PID <= 0 || r.CLISocket == "" {
		return nil, nil, false
	}
	cmdline, err := os.ReadFile("/proc/" + strconv.Itoa(r.PID) + "/cmdline")
	if err != nil || !slices.ContainsFunc(routesWriters, func(w string) bool { return strings.Contains(string(cmdline), w) }) {
		return nil, nil, false
	}
	info, err := os.Stat(r.CLISocket)
	if err != nil {
		return nil, nil, false
	}
	if st, isUnix := info.Sys().(*syscall.Stat_t); !isUnix || uint64(st.Ino) != r.CLIInode {
		return nil, nil, false
	}
	return r.Default4, r.Default6, true
}
