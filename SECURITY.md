# Security policy

## Reporting

Use GitHub's private vulnerability reporting feature if enabled by the repository owner. If it is unavailable, request a private contact without posting exploit details or credentials publicly. Include affected version, impact, reproduction using synthetic data and suggested mitigation. Do not include real secrets, private repository content or personal data. No response-time commitment or bounty is implied.

## Supported versions

The 0.1.x source series is the initial candidate. No maintenance guarantee or verified release is claimed.

## Trust boundaries

Use trusted local Git, project roots, configuration, baseline and RustSec snapshots. Scans do not validate credentials online or execute project code. Git operations require Git 2.45 or newer with security patches. A stale advisory snapshot, exclusions, binary files and heuristic signatures can cause missed findings. Treat exit 2 as incomplete, not clean. Reports and fingerprints remain sensitive. Rotate real exposed credentials immediately. See [configuration](docs/configuration.md), [Git scope](docs/git.md) and [audit](docs/audit.md).
