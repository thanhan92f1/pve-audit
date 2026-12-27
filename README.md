# pve-audit

A read-only command line auditor for [Proxmox VE](https://www.proxmox.com/en/proxmox-virtual-environment)
clusters, with optional checks against Proxmox Backup Server.

> **Status:** under construction, no release yet.

## Why

The Proxmox VE web UI answers "is this one VM fine?" well, but answering
"which of my 300 guests have no recent backup, carry month-old snapshots, or
run without the QEMU guest agent?" means clicking through every guest. People
keep asking for this on the Proxmox forum and end up with ad-hoc shell loops
around `pvesh`/`qm`.

pve-audit talks to the public REST API with an API token, runs a configurable
set of small checks and prints one report you can read, diff, feed into CI or
scrape with Prometheus.

## License

MIT, see [LICENSE](LICENSE).

pve-audit is an independent project. It is not affiliated with, endorsed by or
supported by Proxmox Server Solutions GmbH. "Proxmox" is a trademark of
Proxmox Server Solutions GmbH.
