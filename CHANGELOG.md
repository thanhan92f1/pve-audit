# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Read-only Proxmox VE API client with API token authentication, custom CA,
  certificate fingerprint pinning and no redirect following.
- YAML configuration with strict key checking and `d`/`w` duration units.
- Check registry and the checks `backup-age`, `backup-coverage`,
  `snapshot-age`, `guest-agent`, `disk-options` and `ha-protection`.
- Table, JSON, Markdown and Prometheus textfile output; atomic `-o` writes.
- Exit codes by severity with a configurable `fail_on` threshold.
- Node checks `node-status`, `storage-usage`, `pending-updates`,
  `repositories` and `certificates`; node-level checks skip offline nodes.
- Optional Proxmox Backup Server support (`pbs:` section) with the checks
  `pbs-backup-age` and `pbs-verify`.
