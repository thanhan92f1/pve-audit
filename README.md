# pve-audit

A read-only command line auditor for [Proxmox VE](https://www.proxmox.com/en/proxmox-virtual-environment)
clusters. It asks the public REST API, runs a configurable set of small
checks and prints one report as a table, JSON, Markdown or Prometheus
textfile metrics, with an exit code you can use in CI or cron.

> **Status:** early (v0.1.x). The checks and options may still change before
> v1.0; breaking changes are listed in the [changelog](CHANGELOG.md).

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
| `node-status` | on | nodes that are not online (node checks skip them) |
| `storage-usage` | on | storages above `warn_percent` / `critical_percent`, or not available; shared storages counted once |
| `pending-updates` | on | nodes with pending package updates; `critical_packages` regexes escalate |
| `repositories` | on | APT repository warnings from Proxmox (no-subscription, test repo, parse errors) and the enterprise repo without a subscription |
| `certificates` | on | node certificates that are expired or expire within `warn_before` / `critical_before` |
| `pbs-backup-age` | with `pbs:` | newest backup group snapshot per guest on Proxmox Backup Server, across datastores |
| `pbs-verify` | with `pbs:` | latest PBS snapshot per guest that failed verification, was never verified (after `grace`), or was verified longer ago than `max_age` |

Run `pve-audit checks` for the list built into your binary. Every check is
one file under [`internal/checks`](internal/checks) and registers itself in a
small registry, so adding one does not touch the others.

## Install

Download a binary for Linux, macOS or Windows from the
[releases page](https://github.com/thanhan92f1/pve-audit/releases) and
verify it against `SHA256SUMS`:

```sh
sha256sum -c SHA256SUMS --ignore-missing
install -m 0755 pve-audit_v0.1.0_linux_amd64 /usr/local/bin/pve-audit
```

Or build from source with Go 1.22 or newer:

```sh
go install github.com/thanhan92f1/pve-audit/cmd/pve-audit@latest
```

pve-audit is a single static binary. It does not need to run on a Proxmox
node; any machine that can reach port 8006 works.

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

## Proxmox Backup Server

`backup-age` already sees PBS backups through the PBS storage configured in
Proxmox VE. If you also want to know whether those snapshots were
**verified**, or want to look at datastores that are not attached to the
cluster (an offsite sync target), add a `pbs:` section with its own
read-only token (role `DatastoreAudit`). The PBS token header uses the
`PBSAPIToken=user@realm!name:secret` form; the secret comes from
`token_secret_file` or `PBS_AUDIT_TOKEN_SECRET`.

## Prometheus

```sh
pve-audit -c /etc/pve-audit/config.yaml -format prometheus \
  -o /var/lib/prometheus/node-exporter/pve_audit.prom -fail-on never
```

The file is written atomically, so node_exporter's textfile collector never
reads a partial file. Metrics:

| Metric | Labels | Meaning |
| --- | --- | --- |
| `pve_audit_findings` | `check`, `severity` | findings per check and severity (zeros included) |
| `pve_audit_check_success` | `check` | 1 if the check completed, 0 if it failed |
| `pve_audit_target_findings` | `check`, `node`, `target`, `severity` | findings per guest/node/storage |
| `pve_audit_last_run_timestamp_seconds` | | when the audit finished |

Example alert: `sum(pve_audit_findings{severity="critical"}) > 0`, and
`time() - pve_audit_last_run_timestamp_seconds > 7200` to notice a broken
cron job.

## Scheduling

A systemd timer or cron entry is enough, for example daily at 07:00:

```ini
# /etc/systemd/system/pve-audit.service
[Service]
Type=oneshot
User=pve-audit
ExecStart=/usr/local/bin/pve-audit -c /etc/pve-audit/config.yaml -format prometheus -o /var/lib/prometheus/node-exporter/pve_audit.prom -fail-on never
```

```ini
# /etc/systemd/system/pve-audit.timer
[Timer]
OnCalendar=*-*-* 07:00
Persistent=true

[Install]
WantedBy=timers.target
```

Use `-format markdown` to paste a report into a ticket, or `-format json`
with `jq` for your own processing.

## Limitations

* Backup age is taken from the backup volumes visible on Proxmox VE backup
  storages (`ctime`) or PBS groups; backups stored elsewhere are invisible.
* `pending-updates` reflects the node's last `apt update` (the daily
  `pve-daily-update` job); pve-audit never refreshes the package index.
* The API cannot tell whether a storage is SSD backed. Limit
  `disk-options` to your SSD storages with `storages:`.
* `backup-coverage` relies on `/cluster/backup-info/not-backed-up`, which
  only knows about scheduled backup jobs of this cluster.
* Checks run sequentially and issue one request per guest for configs and
  snapshots; on very large clusters a run can take a while.
* Tested against hand-written fixtures that follow the public API
  documentation, not against every Proxmox release. Please report response
  shapes that differ.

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
