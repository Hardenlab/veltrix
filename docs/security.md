# Security model

A tool that watches your servers must not become the easiest way into them. Veltrix is built around one split:
**the host measures, the app decides**, and the app gets nothing it could use against the host.

## The parts and what each can do

| Part | Runs as | Can | Can't |
| --- | --- | --- | --- |
| Collector | root on the host (it must reach the guests) | read guests and containers, save images, run Syft | receive anything from the network: it has no listener but the request socket |
| Syft | a throw-away user (systemd `DynamicUser`) | read one saved image | reach the network, write the system, use more than `memory_max`, run past its time limit, gain privileges |
| Request socket | systemd on the host | start the requests of its closed list (today `sbom`) | run anything else: one word, `[a-z_]` only, one connection at a time, only from the worker's uid |
| Web app | uid 1001 in Docker, no capabilities, `no-new-privileges` | read the inventory (read-only mount), ask for `sbom`, reach registries, Grype's database and the notification services | reach the host, Docker or the hypervisor |
| VM key (Proxmox) | `veltrix` user in the VM | run `veltrix-export save <image id>` | run anything else (`command=`, `restrict`, `from=` the host only, sudoers for that one script) |

So, if the app were taken over, the attacker would get: what the inventory says (facts about guests and containers,
never their environment variables, commands or secret-looking labels), the configuration and decisions, the
notification targets (see [Secrets](#secrets)), and the ability to ask for a new SBOM round. Not a shell on the
host.

## Untrusted input

- **Images** are content from the internet. Syft reads them in the sandbox above; the app reads only Syft's JSON
  output, and validates the inventory before using it.
- **Registries** answer version checks: the app only reads tag lists and digests from them.
- **The inventory** is validated against the contract of [schema/](../schema/) (format, version, every field); an
  unknown version or a file that doesn't match is refused with an error shown in the pages, not guessed.

## Network

The site has no business on the internet. It is served by Caddy over HTTPS with its own local CA, and it should be
reachable from the LAN only: the firewall of the guest or of the network ([install.md](install.md)). Nothing in the
app needs inbound access from outside. Outbound, it talks to the container registries, Grype's database and the
notification services you configure.

## Login

- Password plus a **mandatory TOTP second factor** on every page, the admin included. The authenticator is set up
  at the first login; a lost device is removed by an administrator, never from the site itself.
- Lockout of the client address after `LOGIN_FAILURE_LIMIT` failures, for `LOGIN_COOLOFF_HOURS` hours.
- Sessions last `SESSION_HOURS`; cookies are secure and HTTP-only; HSTS.
- Content Security Policy: same-origin files only, scripts only with a per-request nonce, no inline styles, no
  framing. htmx runs without `eval` or script tags in answers, only toward the app itself, and doesn't animate the
  `style` attribute when it swaps a fragment (that would be an inline style).
- Every verified user can read the configuration; only staff users change it, and every change is recorded.

## Secrets

- `.env` (mode 600) holds the database password, Django's key and `SECRETS_KEY`.
- The notification targets often hold credentials (an SMTP password, a bot token). They are encrypted in the
  database with `SECRETS_KEY` (Fernet), so a database dump alone doesn't reveal them. The app itself must be able to
  read them to send, so a takeover of the running app does: use dedicated credentials for Veltrix (an app password,
  a bot for this alone) and revoke them if you suspect anything.
- The notification archive and its errors name targets without their secrets.
- Rotating `SECRETS_KEY`: new key first, old key after a comma, `rotate_secrets`, then drop the old key.

## The software itself

Every build of the app's image runs the security checks and stops on a finding: npm audit, pip-audit on hash-locked
dependencies, bandit and ruff, then a Syft SBOM of the whole image checked by Grype (high and critical with a fix
fail the build). The checks can't be skipped: each stage passes a marker the next one needs. The image's SBOM ships
inside it, and the app checks its own image every night like any other.

PostgreSQL, Redis and Caddy come from hardened rebuilds, non-root, pinned by digest after their provenance is
verified. The collector's Syft download is checked against a SHA-256. Details for developers:
[readmes/security.md](../readmes/security.md).

## What it doesn't protect against

See [limits.md](limits.md): exposure is what you declare, the operating systems of host and guests are not
analysed, and a check is only as good as the vulnerability databases behind Grype.
