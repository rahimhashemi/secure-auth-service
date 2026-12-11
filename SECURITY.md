# Security policy

This is a portfolio authentication service, not a production-ready identity provider. No supported production release or response-time SLA is promised.

## Reporting vulnerabilities

Use [GitHub private vulnerability reporting](https://github.com/rahimhashemi/secure-auth-service/security/advisories/new) if enabled. If unavailable, request a private reporting channel through the repository owner's public profile without disclosing vulnerability details.

Include the affected revision, impact, minimal reproduction using synthetic data, and suggested mitigation if available. Do not include real credentials, tokens, customer data or secrets. Do not test systems without authorization.

## Verification and release

Both Java 17 and 21 Maven verification jobs must succeed. The Required CI job aggregates the matrix result, including failures and cancellations. Repository branch protection must explicitly require this check to enforce it.

Dependency snapshot submission requires Dependency Graph to be enabled in repository settings. Enable Dependabot alerts and review advisories before releases. Snapshot submission alone is not a vulnerability scan or a release security gate.

See [security hardening](docs/security-hardening.md) and [engineering guide](docs/engineering-guide.md) for design limitations and deployment considerations.

## Dependency maintenance

Dependabot checks Maven and GitHub Actions weekly. Routine minor and patch version updates are grouped per ecosystem; major updates remain separate. Security updates are not included in these version-update groups. Review advisories promptly rather than waiting for the weekly schedule.

Review release notes, compatibility and resolved transitive dependencies before merging. Require successful Java 17 and 21 verification and Required CI. Major updates and authentication-related changes require particular attention to security behavior and migration compatibility. Do not automatically merge dependency updates. A passing build is not evidence that dependencies are free of known vulnerabilities.
