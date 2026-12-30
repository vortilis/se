# Contributing

Thank you for your interest in VorPilot Server.

## Issues are welcome

Found a bug or missing something? [Open an issue](https://github.com/vortilis/vorpilot/issues/new/choose)
in the VorPilot repository, where issues about VorPilot Server are kept too. Security
problems go through [SECURITY.md](SECURITY.md), never a public issue.

## Pull requests are not accepted

VorPilot Server is developed by a small team outside this repository, and the code
published here is a copy of that work. We cannot take changes from pull requests.
If you have a fix in mind, describe it in an issue: a clear report with the change
you would make is the fastest way to get it in.

## Building and testing

[README.md](README.md#build-from-source) says how to build the images. The tests run
inside the open core, at the release [core.version](core.version) names, with this
repository linked in where the README's table says:

```sh
git clone https://github.com/vortilis/se.git
git clone https://github.com/vortilis/vorpilot.git
git -C vorpilot checkout "$(cut -d ' ' -f 1 se/core.version)"
ln -s "$PWD/se/scout" vorpilot/internal/enterprise
ln -s "$PWD/se/frontend" vorpilot/frontend/src/enterprise
cd vorpilot
go work init . ./internal/enterprise
go test ./internal/enterprise/...

make bindings
cd frontend && npm ci && VORP_SE_TESTS=1 npx vitest run
```

You need the Go that the core's `go.mod` names and Node.js 22.
