# Security policy

## Supported versions

Only the latest released minor version receives security fixes.

## Reporting a vulnerability

Please **do not** open a public issue for security problems.

Report vulnerabilities privately through GitHub:
**Security → Report a vulnerability** on
<https://github.com/thanhan92f1/pve-audit/security/advisories/new>.

Useful details: affected version, configuration (with secrets removed), and
steps to reproduce. You should receive an initial answer within a week.

## Scope notes

* pve-audit only issues `GET` requests and needs an API token with audit-level
  privileges. A report showing that it can be made to change state, leak the
  token (logs, error messages, redirects) or skip TLS verification without
  being asked to is in scope.
* Weak permissions on the token secret file are the operator's responsibility,
  but pve-audit should warn about them; missing warnings are welcome reports.
