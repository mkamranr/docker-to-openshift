# Contributing

Thanks for your interest in improving Docker to OpenShift. Bug reports, fixes and focused feature
proposals are all welcome.

## Before you start

- For anything larger than a small fix, please open an issue first so we can agree on the approach.
- Never include real secrets, hostnames, IP addresses or customer data in issues, fixtures or
  screenshots. Use `example.com` and RFC 5737 / RFC 1918 placeholder addresses.
- Security problems go through [private vulnerability reporting](SECURITY.md), not public issues.

## Development setup

```bash
# Backend: Python 3.11 + uv
make setup && make test

# Frontend: Node 20
make web-setup && make web-test
```

Running the platform locally is described in the [README](README.md#development).

## Pull requests

1. Branch from `main` and keep each PR focused on one change.
2. Add or update tests. Backend tests live in `backend/tests`, frontend tests next to the component
   (`*.test.tsx`).
3. Make sure `make test` and `make web-test` pass. CI runs the same checks on every PR.
4. Describe *what* changed and *why* in the PR description.

## License

By contributing, you agree that your contributions are licensed under the
[Apache License 2.0](LICENSE).
