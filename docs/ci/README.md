# CI workflows

The GitHub Actions workflows are kept here as examples, not in
`.github/workflows/`, because the app that pushes Gunter's branches has no
permission to create or change workflow files.

| File | What it does |
| --- | --- |
| `ci.yml.example` | gofmt, go vet, tests with `-race`, detection rates |
| `release.yml.example` | on a `v*` tag: tests, static binaries for linux and darwin (amd64, arm64), `SHA256SUMS` |

To turn them on, a maintainer copies each file to `.github/workflows/`
without the `.example` suffix (`ci.yml`, `release.yml`) through the GitHub
web interface ("Add file" > "Create new file"), then reviews and commits it
there. Keep both copies in sync when a workflow changes.
