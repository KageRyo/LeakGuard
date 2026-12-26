# Security Policy

## Supported versions

| Version | Supported |
| --- | --- |
| 0.2.x | Yes. Please check the latest release first. |
| 0.1.x | No |

## Report a vulnerability

Do not open a public issue. Send a [private report](https://github.com/KageRyo/LeakGuard/security/advisories/new) with:

- the version or commit, and whether you use the CLI or the GitHub Action
- your operating system, scan mode, report format and `.leakguard.toml`
- the steps to reproduce the problem
- what an attacker could do with it

Use made-up credentials in examples. Never send a real one, even in a private report. If a real credential has leaked, revoke or replace it first.

## In scope

- A matched value, a piece of the scanned text or a hash of the value showing up in a report, log or error message
- A file name or path that adds fake log lines, terminal control codes or GitHub workflow commands to the output
- Files in a scanned repository, or Action inputs, that run code or make LeakGuard read files outside the scan
- The Action running a download that does not match its checksum
- LeakGuard sending scanned data over the network

## Out of scope

- Missed credentials and false positives. Open a normal issue with a made-up example.
- Credentials used as file names. Reports include paths.
- Inputs that LeakGuard is documented to skip, such as archives and binary files. See [Threat model and limitations](README.md#threat-model-and-limitations).
- Findings hidden by a suppression that a pull request adds. This is how suppressions work; see below.

## Safe use

- **Review suppressions in every pull request.** A pull request can edit `.leakguard.toml` or add `leakguard:allow` to a line, and those findings no longer fail the check. Look at the suppressed count, and consider requiring an owner's review for `.leakguard.toml`. See [Suppress intentional findings](README.md#suppress-intentional-findings).
- **Know what the checksum covers.** `SHA256SUMS` comes from the same release as the archive. It catches a damaged download, but it cannot protect you if the release itself was tampered with. To avoid relying on release files, review the source and [build it yourself](README.md#install-from-source).
- **Use the Action on Linux x86_64 runners only.** On Windows and macOS, run the CLI. The scan needs only `contents: read`.
- **Keep other protection on.** A pass does not prove that there are no leaks. Keep your provider's secret scanning and push protection enabled.
