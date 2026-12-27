# Contributing to Guarder

Thanks for your interest in Guarder.

> [!IMPORTANT]
> This is not an official Google product. The code is a demonstration, provided "as-is" and maintained on a best-effort basis. There is no guaranteed response time for issues or pull requests.

## Reporting issues

- Search the existing issues before opening a new one.
- For bugs, include what you ran, what you expected, what happened, and your environment (OS, Go version, CPU or GPU backend, model file).
- Do not paste secrets, API keys, or real customer data into issues.
- For security problems, follow [SECURITY.md](SECURITY.md) instead of opening a public issue.

## Development setup

Guarder links against the LiteRT-LM shared library through Cgo. The library (`lib/liblitert-lm.so`) and the model file (`*.litertlm`) are not stored in this repository. See the Quick Start section of the [README](README.md) for how to get them.

```bash
make build   # build the binary into bin/
make test    # run all tests (needs the LiteRT library and a C++17 compiler)
make fmt     # format the code
make vet     # run go vet
```

The packages that do not depend on LiteRT can be tested without the library:

```bash
CGO_ENABLED=0 go test ./internal/... ./pkg/logger/... ./pkg/sysstats/... ./pkg/telemetry/... ./pkg/utils/...
```

This is what the CI workflow runs on every push and pull request.

## Pull requests

1. Fork the repository and create a branch from `main`.
2. Keep each pull request focused on one change.
3. Add or update tests for the behaviour you change.
4. Run `make fmt` and `make vet` before pushing.
5. Add the Apache 2.0 license header to every new source file.
6. Describe what the change does and how you tested it.

## License

By contributing, you agree that your contributions are licensed under the [Apache License 2.0](LICENSE).
