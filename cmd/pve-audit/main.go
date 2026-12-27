// Command pve-audit runs read-only audit checks against a Proxmox VE cluster.
package main

import (
	"os"

	"github.com/thanhan92f1/pve-audit/internal/cli"
)

func main() {
	os.Exit(cli.Main(os.Args[1:], os.Stdout, os.Stderr, os.Getenv))
}
