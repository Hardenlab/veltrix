# Security policy

## Reporting a vulnerability

Please don't open a public issue for a vulnerability in veltrix: everyone could read it before a fix exists.

Report it privately instead, from the repository's **Security** tab → **Report a vulnerability**. Only the
maintainers see the report. Please include what is affected (app, collector, setup.sh), how to reproduce it, and
what an attacker could do with it.

What happens next:

- an answer within a week (Veltrix is maintained in spare time);
- a fix on `main`, then a published advisory that credits you, unless you'd rather not be named.

## Supported versions

Only the latest `main`: an installation updates with `git pull && sudo ./setup.sh`.

## Scope

In scope: the web app, the collector and its installer, setup.sh, and the security model described in
[docs/security.md](docs/security.md). For example, a way for the app to reach the host beyond its closed list of
requests, or to log in without the second factor.

Not in scope:

- vulnerabilities of the images Veltrix scans: reporting them is what Veltrix is for;
- Grype, Syft and the other tools Veltrix uses: report them to their projects;
- the hardened images (PostgreSQL, Redis, Caddy): report them to
  [Hardenlab/hardened-images](https://github.com/Hardenlab/hardened-images).
