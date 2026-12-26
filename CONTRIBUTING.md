# Contributing

Thanks for helping. Bug reports, ideas and pull requests are welcome.

## Before you start

- For anything bigger than a small fix, open an issue first so we can agree on the approach.
- Security problems go privately through GitHub (**Security → Report a vulnerability** on
  this repository), never public issues. See [SECURITY.md](SECURITY.md).
- Gunter is a security tool: a change that weakens a check, widens what is allowed by
  default, or logs more of a tool call's content needs a clear reason in the pull request.

## Building and checking

Run these before opening a pull request. CI runs the same on every pull request.

```sh
gofmt -l .                                        # should print nothing
go vet ./...
CGO_ENABLED=0 go build ./cmd/gunter
go test -race ./...                               # GUNTER_E2E_RACE=1 also builds the proxies under test with -race
go test -run TestCorpusRates -v ./internal/detect # detection and false-positive rates
```

New behaviour needs tests. A new detection also needs benign cases, so the false-positive
rate stays measured.

Never put tokens, API keys, `.env` files or real customer data in code, tests, fixtures or
commits.

## Texts

Write code, docs and commit messages in English.

## Contributor License Agreement

Before we can merge your first pull request, you need to agree to the
[Contributor License Agreement](CLA.md). To do that, add this comment to your pull request:

> I have read the CLA Document and I hereby sign the CLA

A bot asks for it on your first pull request and records your signature, so you only sign
once.

You keep the copyright in your contribution. The agreement lets the project also offer
Gunter under other licenses (for example in a hosted service), which an AGPL-only
contribution would not allow.
