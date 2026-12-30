# VorPilot Server

VorPilot Server is a web UI for Kubernetes that a team shares: one hub, many clusters, and everyone works with their own permissions. To [VorPilot](https://github.com/vortilis/vorpilot), the open core, it adds per-user permissions on the clusters, agents that connect clusters without opening them to the network, port forwarding, kubectl through the hub, and an Admins area. [How it differs from Server CE](docs/server.md#what-it-adds-to-server-ce).

See it in the [live demo](https://demo.vortilis.com): nothing to install, no sign-in.

VorPilot Server is in beta and free until February 28, 2028. The beta may be extended. If the terms change, we'll announce it well in advance. A hub without a key keeps working with every feature, for up to 10 people at a time. A free key, which an admin gets in the hub, raises that to 99.

## Install

- **On a cluster**: [docs/server.md](docs/server.md), the installation and upgrade guide.
- **To try it on one machine**: [Docker Compose](deploy/trial/README.md).

Every [release](https://github.com/vortilis/se/releases) publishes, for amd64 and arm64:

| | |
|---|---|
| Images | `ghcr.io/vortilis/vorpilot-scout`, `ghcr.io/vortilis/vorpilot-frontend` |
| Charts | `vorpilot-server`, `vorpilot-agent`, `vorpilot-rbac-bootstrap` and `vorpilot-crds` in `oci://ghcr.io/vortilis/charts` and in the Helm repository `https://vortilis.github.io/charts` |

They are built by [a workflow of this repository](.github/workflows/release.yml) and signed. To check an image:

```sh
VERSION=<version>
cosign verify "ghcr.io/vortilis/vorpilot-scout:$VERSION" \
  --certificate-identity "https://github.com/vortilis/se/.github/workflows/release.yml@refs/tags/v$VERSION" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

The same works for a chart in the registry, `ghcr.io/vortilis/charts/vorpilot-server:$VERSION`. A chart as a file, from the Helm repository or a release: `gh attestation verify vorpilot-server-$VERSION.tgz --repo vortilis/se`.

Versions up to 0.20.0 were built in [vortilis/vsb](https://github.com/vortilis/vsb/releases): to check one, put `vsb` in place of `se`.

## Build from source

This repository is an extension of the open core and does not build alone: its code is compiled into the core. [core.version](core.version) names the release of the core it goes with. Docker with buildx and git are all you need:

```sh
build/images.sh                      # both images, for this machine
build/images.sh --core ../vorpilot   # with a local copy of the core
build/images.sh --prefix registry.example.com/vorpilot- --tag my-build   # named for your registry
```

To run your own images, push them and name them in the values of the chart `vorpilot-server`: `scout.image` and `frontend.image`, each with its `repository` and `tag`.

| | What is there | Where it goes in the core |
|---|---|---|
| `scout/` | the backend: identity, agents, cluster visibility, kubectl access, licensing | `internal/enterprise` |
| `frontend/` | the web UI's part | `frontend/src/enterprise` |
| `deploy/` | the Helm charts, the Docker Compose trial, a script for operators | |
| `build/` | how the images are built | |
| `docs/` | the guide | |
| `vorpilot-server.sh` | checks a cluster and writes the values for the hub | |

## Issues and security

Issues are welcome, in the [VorPilot repository](https://github.com/vortilis/vorpilot/issues/new/choose). Pull requests are not accepted: see [CONTRIBUTING.md](CONTRIBUTING.md). Security problems: [SECURITY.md](SECURITY.md).

## License

VorPilot Server is source-available under the [Elastic License 2.0](LICENSE). In short: you may use, copy, change and share it; you may not offer it to others as a hosted or managed service, get around its license key functionality, or remove its licensing and copyright notices. If you pass it on, include the license; if you changed it, say so. The limits of a hub without a key, on people working at the same time and on the length of a kubectl lease, are license key functionality. The text of the license is what counts.

A license key has its own [License Key Terms](frontend/legal/license-key-terms.md). Without a key, the Elastic License is all that applies.

Copyright 2026 The VorPilot Authors ([NOTICE](NOTICE), [AUTHORS](AUTHORS)). The open core is under the Apache License 2.0; the software both are built from keeps its own licenses, which the images carry under `/licenses`; for the packages of the base images, see each image's SBOM.
