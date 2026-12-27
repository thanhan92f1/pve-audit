# pve-audit

A read-only command line auditor for [Proxmox VE](https://www.proxmox.com/en/proxmox-virtual-environment)
clusters. It asks the public REST API, runs a configurable set of small
checks and prints one report as a table, JSON, Markdown or Prometheus
textfile metrics, with an exit code you can use in CI or cron.

> **Status:** under construction, no release yet.

## Why

The Proxmox VE web UI answers "is this one VM fine?" well, but answering
"which of my 300 guests have no recent backup, carry month-old snapshots, or
run without the QEMU guest agent?" means clicking through every guest. People
keep asking for this on the Proxmox forum and end up with ad-hoc shell loops
around `pvesh`/`qm`:

* [Finding all snapshots in cluster](https://forum.proxmox.com/threads/finding-all-snapshots-in-cluster.117478/)
  and [Getting a global list of snapshots](https://forum.proxmox.com/threads/getting-a-global-list-of-snapshots.137253/)
* [Get all VM snapshots](https://forum.proxmox.com/threads/get-all-vm-snapshots.86467/)
* [List all backups](https://forum.proxmox.com/threads/list-all-backups.149027/)

pve-audit does it with one API token and no agent on the nodes.

## Checks

| Check | Default | What it reports |
| --- | --- | --- |
| `backup-age` | on | guests whose newest backup (vzdump or PBS storage) is older than `warn_after` / `critical_after`, or missing |
| `backup-coverage` | on | guests not included in any backup job |
| `snapshot-age` | on | snapshots older than `warn_after` / `critical_after`, optionally more than `max_count` per guest |
| `guest-agent` | on | VMs without the QEMU guest agent enabled |
| `disk-options` | on | VM disks without `discard=on` / `iothread=1`, optionally limited to SSD storages |
| `ha-protection` | on (info) | guests that are neither HA-managed nor protected |

Run `pve-audit checks` for the list built into your binary. Every check is
one file under [`internal/checks`](internal/checks) and registers itself in a
small registry, so adding one does not touch the others.

## Quick start

1. Create a read-only API token, for example:

   ```sh
   pveum user add audit@pve
   pveum acl modify / --users audit@pve --roles PVEAuditor
   pveum user token add audit@pve readonly --privsep 0
   ```

2. Store the secret in a file only you can read (`chmod 600`) or in
   `PVE_AUDIT_TOKEN_SECRET`.
3. Copy [`pve-audit.example.yaml`](pve-audit.example.yaml) to
   `pve-audit.yaml` and adjust it.
4. Run:

   ```sh
   pve-audit -c pve-audit.yaml
   pve-audit -c pve-audit.yaml -format json > report.json
   pve-audit -c pve-audit.yaml -format markdown -checks backup-age,snapshot-age
   ```

## Usage

```
pve-audit [run] [flags]    run the enabled checks and print a report
pve-audit checks           list the available checks
pve-audit validate [-c f]  validate the configuration without connecting
pve-audit version          print the version

  -c, -config FILE    configuration file (default $PVE_AUDIT_CONFIG or pve-audit.yaml)
  -f, -format FMT     table, json, markdown or prometheus (default table)
  -o, -output FILE    write the report to FILE atomically instead of stdout
  -checks LIST        comma-separated check ids to run (overrides enabled)
  -fail-on LEVEL      info, warning, critical or never (default from config, else warning)
  -timeout DURATION   overall time limit (default 5m)
```

Exit status: `0` no findings at or above `fail_on`, `1` warning, `2`
critical, `3` error (bad configuration, API unreachable, or any check
failed so the audit is incomplete).

## Security

* Only `GET` requests are sent; the token needs no write privilege
  (`PVEAuditor` is enough).
* The token secret is read from a file or an environment variable, never
  from the YAML file, and never printed: not in errors, not in reports,
  not in `%v` formatting.
* TLS is verified against the system trust store by default. Use
  `ca_file` (for example `/etc/pve/pve-root-ca.pem`) or pin the SHA-256
  `fingerprint` of the node certificate. `insecure_skip_verify` exists for
  labs and prints a warning.
* Redirects are never followed, so the token cannot be forwarded to
  another host.

## License

MIT, see [LICENSE](LICENSE).

pve-audit is an independent project. It is not affiliated with, endorsed by or
supported by Proxmox Server Solutions GmbH. "Proxmox" is a trademark of
Proxmox Server Solutions GmbH.
