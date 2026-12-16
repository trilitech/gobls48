# Security Policy

## Supported Versions

gobls48 has no release yet. Security fixes will cover the latest release
line once there is one.

## Reporting a Vulnerability

Please do not report security vulnerabilities in public GitHub issues,
discussions, or pull requests.

Private vulnerability reporting is enabled on GitHub for this repository and
is the preferred reporting channel:

1. Go to the repository's Security page.
2. Open the advisories section.
3. Use **Report a vulnerability** to send the report privately.

If GitHub private reporting is not suitable for your case, email
[security@tezos.com](mailto:security@tezos.com).

When possible, include:

- A clear description of the issue and the affected component (BLS48-581
  signatures, the cgo bindings, the C code derived from Octez, or the bundled
  MIRACL Core code).
- Steps to reproduce the problem or a proof of concept.
- The affected gobls48 commit or version, your Go version, C compiler and
  platform, and any relevant configuration (CGO_CFLAGS in particular).
- Any suggested mitigations or fixes you are aware of.

A flaw that also affects Octez's `bls48-581-signature` library, from which
gobls48's C code and its MIRACL copy come, is reported the same way: we
coordinate with the Octez maintainers.

Never include private keys, credentials, or other secrets in a report:
redact them from code samples and logs.

We will review the report, acknowledge receipt, and coordinate remediation
privately.
