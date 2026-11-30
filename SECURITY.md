# Security policy

This library keeps secrets out of stored build data, so a way to get a secret past it is a
vulnerability, and so is a way to make it crash or stall on crafted input.

## Reporting a vulnerability

Please do not open a public issue for one. Email [security@bitrise.io](mailto:security@bitrise.io)
with:

- what gets through or goes wrong,
- an input that shows it (a line, an env key and value, or a config) and the output you got,
- the version or commit you used.

The limits listed under "What it does and does not redact" in the [README](README.md) are known
and are not vulnerabilities, but a report that one of them is described wrongly is welcome.

## Supported versions

Fixes go into the latest release.
