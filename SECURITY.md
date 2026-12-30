# Security policy

## Reporting a vulnerability

**Do not open a public issue for a security problem.** Use the [private
vulnerability reporting](https://github.com/vortilis/vorpilot/security/advisories/new)
of the VorPilot repository, which takes reports about VorPilot Server too, or email
**support@vortilis.com** with `security` in the subject.

Include what you did, what happened, the version of the hub (the image tag) and of
Kubernetes, and how the cluster is connected: through an agent or directly. A proof
of concept helps. Leave out live tokens, kubeconfigs and license keys.

We will confirm we received your report and tell you what we decide to do about
it. We do not promise a response time. There is no bug bounty.

## Supported versions

Fixes ship in the next release and are not backported. The hub is upgraded with its
chart: see [Upgrades](docs/server.md#upgrades).

## Scope

In scope: the code in this repository, and the images and charts released from it.
What the hub can do on your clusters, and how to protect it, is described in
[the guide](docs/server.md#security-what-the-hub-can-do-on-your-clusters).

Out of scope: denial of service, load testing, scanner output with no demonstrated
impact, missing headers with nothing behind them, the trial in `deploy/trial`, whose
passwords are public, and tests on hubs or clusters that are not yours. A signed-in
user who gets more than their permissions allow is in scope.

## Verifying a release

The images and charts are signed: [README.md](README.md#install) shows how to check
one. The SHA-256 of every file attached to a release is in its `checksums.txt`.
