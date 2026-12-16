# Security model

## Trust boundaries

- **Bearer token = bridge access.** On Windows it is DPAPI-sealed for the
  current user; on other platforms it is a `0600` file. Treat it like a
  password. The panel only shows its last 4 characters; copying it requires
  the loopback panel session.
- **Tailnet channel = tailnet trust.** When enabled, any device that can
  reach this machine over Tailscale (source in `100.64.0.0/10`) can call
  tools at the current profile without a token. Only enable it if you trust
  every device and user in your tailnet. It is off by default.
- **Power profile = shell access.** `run_command` and `run_job` are not
  sandboxed and can access anything your user can. Standard profile limits
  `run_command` to an allowlist with no chaining/redirection, but allowlisted
  programs (git, go, npm, python, ...) can still execute code from the
  project. Readonly is the only profile that cannot modify anything.
- **Panel = local user.** The panel binds `127.0.0.1` only, requires a
  per-run session cookie, and returns 404 to non-loopback sources. Any
  local process running as you can still read the config directory; that is
  outside this threat model.

## Defaults

- Profile: `standard`
- Tailnet channel: off
- Project root: unset; bridge does not start until you choose one
- No public tunnel, no autostart, no telemetry

## Guardrails (not a sandbox)

Path confinement, link rejection, sensitive-file blocking, checkpoint
snapshots, pause-writes, rate limiting, audit log and output redaction
protect against accidental agent drift in your own trusted sessions. They do
not make the bridge safe to expose to untrusted callers. If you need that,
run it in a VM/container or under a dedicated low-privilege user.

## Reporting

Open a GitHub issue for non-sensitive reports. For vulnerabilities, contact
the maintainer privately first and allow time to fix before disclosure.
Rotate the token (delete the config directory's token/settings and restart)
if you believe it leaked.

Public tunnels forward to a dedicated loopback listener that always
requires the Bearer token and clamps the profile to standard unless
the user explicitly unlocks public power. Named-tunnel tokens are
DPAPI-sealed on Windows (0600 file elsewhere) and never echoed.
