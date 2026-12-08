# Security Policy — Kore-IDS (`kore-ids`)

## Supported Versions

| Version | Supported |
| ------- | --------- |
| `main` (v2.x) | Security fixes on a best-effort basis |
| Release tags (`v2.x`) | Yes |

## Reporting a Vulnerability

**Do not open a public GitHub issue for security vulnerabilities.**

Please report privately via one of:

- GitHub Security Advisories for this repository ("Report a vulnerability"), or
- Email the maintainer at <y.narendrareddy@zohomail.in>.

Include:

1. Affected component (core library, edge daemon, firmware, ROS 2 package).
2. Version / commit hash.
3. Reproduction steps or a proof-of-concept.
4. Impact assessment (confidentiality / integrity / availability / safety).
5. Whether the issue is already public.

We aim to acknowledge within 5 business days and to provide a remediation
timeline within 14 days.

## Security Model (summary)

- **Wire authenticity**: HMAC-SHA256 (truncated 128-bit) with optional
  ChaCha20-Poly1305 AEAD (v2 frames).
- **Key provisioning**: production deployments MUST supply a master key via
  a file with `0600` permissions (systemd `LoadCredential`) or an
  operator-managed environment variable. The built-in development key is for
  simulation only and is rejected in strict mode.
- **Audit integrity**: HMAC-chained, boot-epoch separated, durable
  (`fdatasync`) append log with an offline verifier.
- **Safety separation**: hardware STO is independent of the Linux/ROS 2
  companion computer; a missing heartbeat or key failure fails closed.
- **Least privilege**: the Linux daemon runs as a dedicated `ids` user with a
  reduced capability set and systemd sandboxing.

## Known Limitations (pre-1.0)

- Replay state is in RAM on some platforms; see the TARA and roadmap.
- RPi3 bare-metal watchdog arming and secure boot are tracked in the roadmap.
- The dashboard must be bound to loopback or fronted by TLS; do not expose it
  directly to untrusted networks.
