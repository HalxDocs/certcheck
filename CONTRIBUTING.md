# Contributing to certcheck

Thanks for your interest. Issues and pull requests are welcome.

## Report a bug or ask for a feature

Open an issue at https://github.com/HalxDocs/certcheck/issues.

Please include:

- What you ran, for example `certcheck -days 14 example.com`.
- What you expected to see.
- What you saw, with the full output and the exit code (`echo $?`).
- Your operating system and the output of `certcheck -version`.

Do not paste private keys or real customer host names.

## Set up the development environment

You need Go 1.21 or newer.

```sh
git clone https://github.com/HalxDocs/certcheck.git
cd certcheck
go build -o certcheck .
go vet ./...
go test ./...
```

## Make a change

1. Fork the repository and create a new branch.
2. Keep the change small and focused on one thing.
3. Add or update tests for the change. Tests must not need the internet.
4. Update `README.md` if you change a flag, a status value, or the output.
5. Run `gofmt -l .`, `go vet ./...` and `go test ./...` before you open a pull request.

## Ground rules

- Do not add third-party dependencies. certcheck is one binary with the Go standard library only.
- Keep the style of the existing code.
- Use simple, short sentences in docs and errors.
- Do not commit a built binary. It is in `.gitignore`.
- Commits should say why the change is needed.

The CI workflow runs `go build`, `go vet` and `go test` on every push and pull request. A pull request must pass CI before it is merged.

## License

By contributing, you agree that your work is released under the MIT License. See [LICENSE](LICENSE).
