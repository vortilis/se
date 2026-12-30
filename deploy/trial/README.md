# Try VorPilot Server on your machine

One command starts two small Kubernetes clusters in Docker, installs the hub in
the first one with its Helm charts, as
[the installation guide](../../docs/server.md)
does, and connects the second one the way a CI pipeline does. No DNS names, no
certificate, no license key, no registration.

> **Port forwarding from the UI does not work out of the box.** `vorpf`, the
> helper that brings a port forward to your computer, accepts only a certificate
> your system trusts, and the trial signs its own. [Trust the trial's
> certificate authority](#port-forwarding) first, or use `kubectl port-forward`
> as Bob, which works without it.

> **For your own machine only.** The passwords and secrets are public, the
> cluster containers are privileged. The trial listens on 127.0.0.1.

You need Docker with Compose 2.23.1 or later, about 2 GB of free memory for it,
and kubectl 1.31 or later for the kubectl part.

```bash
curl -fsSLO https://github.com/vortilis/se/releases/latest/download/compose.yaml
docker compose -f compose.yaml up -d             # start: a few minutes the first time
docker compose -p vorpilot-trial logs install    # how to sign in, what to try
docker compose -p vorpilot-trial down -v         # remove everything
```

Open https://localhost:9443 and accept the certificate. For another port set
`VORPILOT_PORT`, in every command that names `compose.yaml`.

### What happens during the start

The first start takes a few minutes, most of it downloads. `up -d` returns only
when the hub is installed; until then it shows `install-1 Waiting`. Once it
does, you can follow the steps in another terminal:

```bash
docker compose -p vorpilot-trial logs -f install
```

1. Docker downloads the images and starts the two clusters.
2. `install` sets up cert-manager, the identity provider and VorPilot Server in
   `hub`, then connects `hub` to itself. Its log counts six steps.
3. `ci` connects `prod`, which appears in the UI within a minute.

If the start was interrupted, run `up -d` again. If the cluster `prod` does not
appear, `docker compose -p vorpilot-trial logs ci` says why.

## What to try

Both people have the password `vorpilot`.

1. **bob@example.com** is an administrator and sees the clusters `hub` and
   `prod`. A connected cluster is visible to administrators only: in **Admins
   area → Cluster visibility** he shows both to the group `developers` and
   allows it kubectl.
2. **alice@example.com** is a developer; sign in as her in another browser or a
   private window. She sees both clusters and can read the applications, but no
   Secret (the Kubernetes role `view`). Deleting a pod `web` of `prod`, namespace
   `shop`, is refused; Bob can do it.
3. The same with kubectl: each downloads a file in **Settings → kubectl access →
   Download kubeconfig**. Save them as `alice.yaml` and `bob.yaml` and keep them
   apart: the contexts have the same names.

   ```bash
   kubectl --kubeconfig alice.yaml --context vp-prod -n shop get pods
   kubectl --kubeconfig alice.yaml --context vp-prod -n shop delete pod -l app=web   # Forbidden
   kubectl --kubeconfig bob.yaml --context vp-prod -n shop delete pod -l app=web
   ```

   The one-line setup on that page (`curl … | sh`) does not accept the trial's
   certificate: use the download.

## Port forwarding

Until your system trusts the trial's certificate authority, a port forward
opened in the UI never connects. The authority is made at the first start. The
only site it can vouch for is `localhost`, so nobody can use it to imitate
another one; still, remove it when you are done. Save its certificate:

```bash
docker cp vorpilot-trial-install-1:/admin/ca.crt vorpilot-trial-ca.crt
```

Then trust it, and remove it when you are done with the trial:

| | Trust | Remove |
|---|---|---|
| macOS | `security add-trusted-cert -r trustRoot -p ssl -k ~/Library/Keychains/login.keychain-db vorpilot-trial-ca.crt` | `security delete-certificate -c "VorPilot trial CA" -t ~/Library/Keychains/login.keychain-db` |
| Windows | `certutil -user -addstore Root vorpilot-trial-ca.crt` | `certutil -user -delstore Root "VorPilot trial CA"` |
| Debian, Ubuntu | `sudo cp vorpilot-trial-ca.crt /usr/local/share/ca-certificates/ && sudo update-ca-certificates` | `sudo rm /usr/local/share/ca-certificates/vorpilot-trial-ca.crt && sudo update-ca-certificates --fresh` |

A new trial after `down -v` has a new authority: remove the old one first.

## What runs

| Container | Its part |
|---|---|
| `hub` | the hub's cluster (k3s): Traefik as the Gateway API controller, cert-manager, VorPilot, Dex with two people |
| `prod` | the second cluster (k3s): a few applications and the agent, which connects out; the hub reaches this cluster only through it |
| `install` | the administrator: runs `helm install` for cert-manager and the hub, connects the hub's own cluster, exits |
| `ci` | the pipeline: hands the hub an enrollment token and installs the agent in `prod`, exits. On the hub its account may create such requests and nothing else. Again: `docker compose -f compose.yaml run --rm --no-deps ci` |

The scripts, the hub's values and the identity provider are all in
[compose.yaml](compose.yaml). A real installation differs in the address, the
identity provider and the number of replicas: this one runs one of each part.
