# Contributing

Thanks for taking the time to contribute.

## Ground rules

* pve-audit is **read-only** by design. Pull requests that add calls which
  change state on a Proxmox VE or Proxmox Backup Server host (POST, PUT, DELETE)
  will not be accepted.
* Never put real hostnames, IP addresses, tokens or customer data in issues,
  fixtures or tests. Use `example.com`, `192.0.2.0/24`, `198.51.100.0/24`,
  `203.0.113.0/24` and `2001:db8::/32`.
* Keep the public surface small: a new check is one file under
  `internal/checks/` plus its tests and fixtures.

## Development

```sh
go vet ./...
go test -race ./...
golangci-lint run
```

Fixtures under `testdata/` are hand-written to match the response shapes shown
in the [Proxmox VE API viewer](https://pve.proxmox.com/pve-docs/api-viewer/) and
the [Proxmox Backup Server API viewer](https://pbs.proxmox.com/docs/api-viewer/).
If you find a field that real servers return differently, please add a fixture
that reproduces it.

## Adding a check

1. Create `internal/checks/<name>.go` and register it from `init()` with
   `Define(...)`.
2. Give it an options struct with sensible defaults and a `Validate` method if
   options can be invalid.
3. Add a table-driven test that runs the check against the fixture server.
4. Document the check and its options in `README.md` and `CHANGELOG.md`.

## Commit and PR style

Small, focused pull requests with a clear description are easiest to review.
CI (lint, vet, tests on Linux, macOS and Windows) must be green before merge.
