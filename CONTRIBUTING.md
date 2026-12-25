# Contributing

Found a problem or have an idea? Open an
[issue](https://github.com/Vlad-Mirzoian/supply-chain-audit/issues/new/choose).
Report vulnerabilities in `ssca` itself privately, see [SECURITY.md](SECURITY.md).

Changes come as pull requests to `main`. For anything larger than a small fix,
please open an issue first.

- Run `go test ./...`, `go vet ./...`, `gofmt` and
  [`golangci-lint run`](https://github.com/golangci/golangci-lint) before
  you send it. The tests need no network. The linter checks only that no
  function is too complex: split one that is into steps.
- Add a test for new behaviour and for every fix.
- If users notice the change, add a line under "Unreleased" in
  [CHANGELOG.md](CHANGELOG.md).

Contributions are published under the [MIT license](LICENSE).
