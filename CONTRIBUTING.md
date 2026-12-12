# Contributing

This repository is a security-focused portfolio implementation. Discuss substantial authentication, session or persistence changes before opening a pull request. Public visibility does not grant a license to reuse or redistribute the code.

## Local verification

Use Java 17 or 21 and Docker for the integration-test infrastructure:

```sh
bash mvnw -B clean verify
```

Follow the [local development guide](docs/local-development.md) for setup. Add regression tests for changed security behavior, including failure paths and concurrency where relevant. Preserve existing migration history and never commit real tokens, credentials or personal data.

## Reporting and review

Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md), not in public issues. For ordinary defects, include the affected revision, synthetic reproduction and expected behavior. Keep pull requests focused, document trade-offs and report actual test results. A passing test suite is not a production security certification.
