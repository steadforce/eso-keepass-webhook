# ESO KeePass Webhook

[![CI](https://github.com/steadforce/eso-keepass-webhook/actions/workflows/ci.yaml/badge.svg?branch=main)](https://github.com/steadforce/eso-keepass-webhook/actions/workflows/ci.yaml)
[![Nightly patch release](https://github.com/steadforce/eso-keepass-webhook/actions/workflows/nightly-patch-release.yaml/badge.svg?branch=main)](https://github.com/steadforce/eso-keepass-webhook/actions/workflows/nightly-patch-release.yaml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
[![Go 1.26+](https://img.shields.io/badge/go-1.26%2B-blue)](go.mod)
[![Release](https://img.shields.io/github/v/release/steadforce/eso-keepass-webhook)](https://github.com/steadforce/eso-keepass-webhook/releases)

Serves entries from a [KeePass](https://keepass.info/) database to the
[External Secrets Operator](https://external-secrets.io/) (ESO) through its
[webhook provider](https://external-secrets.io/latest/provider/webhook/), so they can be used as
Kubernetes Secrets.

```text
ExternalSecret ──▶ ESO ──HTTP(S)──▶ eso-keepass-webhook ──▶ database.kdbx (mounted Secret)
                    │
                    └──▶ Kubernetes Secret
```

- Reads KDBX 3.1 and 4.x (AES-256, ChaCha20 or Twofish; key derivation with Argon2d, Argon2id or AES-KDF), unlocked with
  a password and/or key file
- Fields, custom fields, field references and attachments
- Reloads the database and auth token when they change, without a restart
- Optional HTTPS; a renewed certificate is picked up without a restart
- A single static Go binary in a distroless image (about 17 MB) for `linux/amd64` and `linux/arm64`, and a Helm chart

## Quick Start

Requires ESO in the cluster, and `kubectl` and `helm` with access to it. Put the database and its master
password into a Secret, then install the chart:

```bash
 kubectl create namespace keepass
 kubectl -n keepass create secret generic keepass-database \
   --from-file=database.kdbx=./secrets.kdbx \
   --from-file=password=./password.txt
 helm install eso-keepass-webhook oci://ghcr.io/steadforce/charts/eso-keepass-webhook -n keepass
```

It deploys the webhook, has ESO generate an auth token and creates a `ClusterSecretStore` named
`keepass`. See the [chart's README](charts/eso-keepass-webhook/README.md) for all options.

## Usage

`remoteRef.key` is the path of the entry, `remoteRef.property` the field:

```yaml
apiVersion: external-secrets.io/v1
kind: ExternalSecret
metadata:
  name: postgres
spec:
  secretStoreRef:
    kind: ClusterSecretStore
    name: keepass
  target:
    name: postgres
  data:
    - secretKey: password
      remoteRef:
        key: apps/postgres/admin   # group "apps" › group "postgres" › entry "admin"
        property: password
    - secretKey: api-key
      remoteRef:
        key: apps/postgres/admin
        property: API KEY          # custom field
  # Or every field of the entry at once:
  # dataFrom:
  #   - extract:
  #       key: apps/postgres/admin
```

- **Paths** start below the root group: `Entry`, `Group/Entry`, `Group/Subgroup/Entry`.
  Titles and group names must not contain `/`.
- **Fields** are `username`, `password`, `url`, `notes` and any custom field. Field references
  like `{REF:P@I:…}` are resolved.
- **Attachments** are returned by file name, byte for byte: `property: tls.crt`.
- Without `property`, all fields of the entry are returned as JSON; attachments are not included.
- A path, field or attachment that matches more than once is an error.

## API

| Request | Response |
|---|---|
| `GET /v1/secret?path=<path>&property=<name>` | Raw field value, or attachment content |
| `GET /v1/secret?path=<path>` | JSON object with all fields |
| `GET /healthz` | `ok` (no auth) |

`/v1/secret` requires `Authorization: Bearer <token>`. Status codes: `400` missing path,
`401` bad token, `404` entry, field or attachment not found (ESO treats this as "secret deleted"),
`409` ambiguous path or name, `500` broken field reference. Other methods than `GET` get `405`.

## Configuration

| Variable | Description |
|---|---|
| `KDBX_PATH` | Database file (required) |
| `KDBX_PASSWORD_FILE` | File with the master password (re-read on reload) |
| `KDBX_PASSWORD` | Master password; prefer `KDBX_PASSWORD_FILE` |
| `KDBX_KEYFILE` | Key file |
| `KDBX_RELOAD_INTERVAL` | Seconds between checks for a changed database, password or key file, default `10` |
| `AUTH_TOKEN_FILE` / `AUTH_TOKEN` | Bearer token clients must send (required); the file is re-read when it changes |
| `TLS_CERT_FILE` / `TLS_KEY_FILE` | Certificate and key (PEM) for HTTPS. Both or none; re-read on change, no restart |
| `PORT` | Listen port, default `8080` |
| `LOG_LEVEL` | Default `INFO` |

At least one of password or key file is required. A trailing newline in secret files is ignored. As in KeePass, an
empty password counts as no password, so a key-only database opens although the password file is empty.

A changed database, password or key file is loaded in the background and replaces the previous
version once it has loaded; until then, and if loading fails, the previous version is served.
Every load is logged with its duration. Use KDBX 4 with Argon2d or Argon2id (KeePassXC's defaults): AES-KDF with
many rounds can take minutes to load. A database with any other key derivation function is refused with an error that
names it.

## Upgrading from the Python Version

The Go service replaces the Python service (releases up to `v0.x`) in the `1.0.0` release, which is allowed to break
compatibility. The API, the status codes and the environment variables are the same. These known differences can
affect an existing deployment:

- **`LOG_LEVEL` knows fewer names.** Python's `logging` also took `FATAL` and `NOTSET`; the Go service accepts `DEBUG`,
  `INFO`, `WARN`/`WARNING` and `ERROR`/`CRITICAL`, and refuses to start with another name.
- **An empty password next to a key file means key only**, as in KeePass. The Python service tried the empty string as
  a password, so a key-only database failed there with an empty password file.

## Encrypt the Traffic (TLS)

Set `tls.enabled=true` and the webhook serves HTTPS, the `ClusterSecretStore` calls `https://` and trusts the CA you
name. This needs a webhook release with TLS support (the Go-based releases): the older Python releases ignore the
setting, so the pod would keep serving plain HTTP while ESO and the probes call it over HTTPS. Nothing else is needed
in the cluster: no service mesh, and cert-manager only if you want it. The service reads a renewed certificate when its
files change, so a renewal needs no restart. Pick where the certificate comes from:

```yaml
# 1. cert-manager with its own CA. The chart creates a self-signed Issuer, a CA Certificate and an Issuer in the
#    release namespace; that CA signs only this webhook. No cluster-wide issuer is involved.
tls:
  enabled: true
  certManager:
    enabled: true
```

```yaml
# 2. cert-manager with an issuer you already have. Add `caKey: ""` when ESO trusts the issuer's CA already
#    (a private CA in ESO's own trust store; a public CA cannot issue for the internal Service name).
tls:
  enabled: true
  certManager:
    enabled: true
    issuerRef: {name: company-issuer, kind: ClusterIssuer, group: cert-manager.io}
```

```yaml
# 3. A Secret you manage with tls.crt and tls.key (and ca.crt), from any source.
tls:
  enabled: true
  secretName: keepass-tls
  # caBundle: "<PEM>"   # when the Secret has no ca.crt
```

The certificate covers the Service name (`<name>.<namespace>.svc`, with the shorter and `.cluster.local` forms; add
more with `tls.certManager.extraDnsNames`). ESO reads the CA from the Secret (`tls.caKey`), so its controller must be
allowed to read that Secret; with `tls.caBundle` the CA is part of the `ClusterSecretStore` instead. The Service and
the container port are named `https`.

Without the chart, set `TLS_CERT_FILE` and `TLS_KEY_FILE` and give ESO an `https://` URL with `caBundle` or
`caProvider`.

Two things to know when you check the result:

- A `ClusterSecretStore` can show `Ready` while ESO does not trust the webhook's certificate: with a wrong or missing
  CA the store stays `Ready`, and every `ExternalSecret` that uses it fails with `x509: certificate signed by unknown
  authority`. Only a synced `ExternalSecret` proves the setup.
- On a fresh install the store can show `InvalidProviderConfig` for a while, because ESO validated it before the pod
  and its certificate existed. ESO checks the store again on its own; annotating the store makes it check at once. With
  Argo CD you can also order them: give the chart one sync wave and the store a later one (see "Annotations" below).

### Renewing the Certificate and Rotating the CA

The webhook's certificate renews itself (cert-manager: every 60 days by default) under the same CA, so both the old and
the new certificate validate and ESO sees no change. ESO reads the CA again on every sync, with no cache: after a
change of the CA Secret, the next sync of each `ExternalSecret` uses it (measured: 1 to 6 seconds, depending on when
the sync runs), and a store that has failed recovers as soon as the CA is right again.

Replacing the CA itself (a new CA key) is different: cert-manager writes the new certificate and the new `ca.crt` into
the same Secret, ESO trusts the new CA at once, but the pod keeps serving the old certificate until kubelet has updated
its mounted copy of the Secret. That took about a minute in a test (kubelet's delay, not ESO's), during which syncs
fail with `x509: certificate signed by unknown authority`. The `ExternalSecret`s retry on their own.

To rotate without a single failed sync, let ESO trust the old and the new CA together while the certificate changes.
`tls.caBundle` takes a PEM bundle with several certificates (the same works from a Secret with `tls.caKey`). With the
chart's own CA:

1. Issue the new CA: delete the `<name>-ca` Secret, and cert-manager creates a new CA from the same `Certificate`.
2. Set `tls.caBundle` to the old CA certificate followed by the new one (the new one is `tls.crt` of the `<name>-ca`
   Secret) and apply it.
3. Issue the webhook's certificate again under the new CA: delete the `<name>-tls` Secret. Wait until the pod serves
   the new certificate (its log says `loaded the renewed TLS certificate`).
4. Remove `tls.caBundle` (the chart reads `ca.crt` of the `<name>-tls` Secret again), or keep only the new CA in it.

On a cluster this ran with no failed sync, while the pod needed 66 seconds to pick up the new certificate.

## Annotations

`commonAnnotations` goes on every object the chart creates. Each kind of object also has a map of its own, which is
added to the common ones and wins when both set the same key: `deployment.annotations`, `service.annotations`,
`networkPolicy.annotations`, `clusterSecretStore.annotations`, `auth.annotations` (the generated token's `Password` and
`ExternalSecret`) and `tls.certManager.annotations` (the cert-manager `Issuer`s and `Certificate`s). `podAnnotations`
is for the pods. For example, with Argo CD, apply the chart after ESO and the store after the webhook is running:

```yaml
commonAnnotations:
  argocd.argoproj.io/sync-wave: "100"
clusterSecretStore:
  annotations:
    argocd.argoproj.io/sync-wave: "101"
```

## Security Notes

- Anyone holding the auth token can read **every** entry in the database. Use a database that
  contains only what the cluster needs.
- The chart's NetworkPolicy lets only ESO's controller reach the webhook, and blocks all its
  outgoing traffic. It assumes ESO's defaults (namespace `external-secrets`); adjust
  `networkPolicy.from` otherwise, or ESO cannot reach the webhook.
- Traffic between ESO and the webhook is plain HTTP unless you turn on `tls` (see "Encrypt the Traffic (TLS)"). ESO's
  webhook provider has no client certificate, so TLS is one-way: it encrypts the traffic and lets ESO verify the
  webhook, while the auth token and the NetworkPolicy protect the webhook in turn. For mutual TLS use a service mesh.
- Loading the database allocates the KDF's memory cost (KeePassXC default: 64 MiB). Raise the
  memory limit if your database uses a higher setting.

## Development

Run all commands from the repository root. Go 1.26 or newer runs the checks directly; the `docker run` variants need
only Docker.

### Go Service

```bash
 go vet ./... && go test -race ./...
 gofmt -l .
 go test -coverpkg=./... -coverprofile=cover.out ./... && go tool cover -func=cover.out
 go run golang.org/x/vuln/cmd/govulncheck@v1.11.0 ./...
```

`gofmt -l` lists files that need formatting. The third command prints the test coverage per function (`go tool cover
-html=cover.out` opens a report with the covered lines); the CI job shows the total in its summary and does not fail
below a threshold. The same checks in containers, with the tool versions of the CI pipeline:

```bash
 docker run \
   -e GOPATH=/tmp/go \
   -e HOME=/tmp \
   --entrypoint sh \
   --rm \
   -u $(id -u) \
   -v "$(pwd):/apps" \
   -w /apps \
   golang:1.26 -c 'go vet ./... && go test -race ./... && test -z "$(gofmt -l .)"'
 docker run \
   -e GOPATH=/tmp/go \
   -e HOME=/tmp \
   --rm \
   -u $(id -u) \
   -v "$(pwd):/apps" \
   -w /apps \
   golangci/golangci-lint:v2.16.0 golangci-lint run
```

### Chart

The CI pipeline lints the chart with Helm 4.3.0 and runs the unit tests; `helm-docs` writes the values table of
the chart's README from `values.yaml`.

```bash
 docker run \
   -e HOME=/tmp \
   --rm \
   -u $(id -u) \
   -v "$(pwd):/apps" \
   -w /apps \
   alpine/helm:4.3.0 lint --strict charts/eso-keepass-webhook
 docker run \
   -e HELM_CACHE_HOME=/tmp/helm/.config \
   --rm \
   -u $(id -u) \
   -v "$(pwd):/apps" \
   -w /apps \
   helmunittest/helm-unittest:4.3.0-1.2.1 --strict charts/eso-keepass-webhook
 docker run \
   --rm \
   -u $(id -u) \
   -v "$(pwd):/helm-docs" \
   jnorwood/helm-docs:v1.14.2
```

### Run Locally

```bash
 KDBX_PATH=./test.kdbx KDBX_PASSWORD=... AUTH_TOKEN=dev go run ./cmd/eso-keepass-webhook
 curl -H 'Authorization: Bearer dev' 'localhost:8080/v1/secret?path=Group/Entry&property=password'
```

### Build the Image

```bash
 docker build -t eso-keepass-webhook .
```

The release pipeline builds the image for `linux/amd64` and `linux/arm64`.

### Test Data

The tests read the KeePass databases in [`testdata/`](testdata), which other programs than the service wrote:

- `testdata/generate.py` writes most of them with [pykeepass](https://github.com/libkeepass/pykeepass), an independent
  KeePass implementation (the instructions are in the script).
- `testdata/generate-keepassxc.sh` writes `keepassxc31.kdbx` with `keepassxc-cli`, a KDBX 3.1 database from KeePassXC.
  `keepassxc4.kdbx` is the same database saved as KDBX 4 in the KeePassXC GUI, and `testdata/derive-keepassxc41.sh`
  derives `keepassxc41.kdbx` (KDBX 4.1) from it.
- `argon2id.kdbx`, `twofish.kdbx` and `chacha20.kdbx` were created in the KeePassXC GUI, because only the GUI can choose
  the cipher and the key derivation function (the script describes their content).

All passwords and keys in that folder are test values.

## Releases

Tags are semantic versions with a `v` prefix (`v1.2.3`). Every release publishes the image
`ghcr.io/steadforce/eso-keepass-webhook:1.2.3` (also `1.2`), the chart
`oci://ghcr.io/steadforce/charts/eso-keepass-webhook` and a GitHub release with generated notes, a signed SBOM and a
card in the Teams release channel (secret `STEADOPS_RELEASE_MS_TEAMS_WEBHOOK`). The notes list the merged pull requests
grouped by label as configured in [`.github/release.yaml`](.github/release.yaml): Renovate pull requests carry the
label `dependencies`. Label a pull request `skip-changelog` to leave it out.

- **Manual release (minor, major, first stable release):** push a tag `vX.Y.Z` on `main`. Tags with a hyphen
  (`v1.0.0-rc.1`) are published as prereleases. Push the tag and nothing else: CI creates the release itself, with the
  title `vX.Y.Z`, the generated notes and the SBOM. Do not create the release by hand in the GitHub UI. Releases of this
  repository are immutable, so a release that is published before CI has finished cannot get the SBOM, and CI stops at
  the start of its first job for a tag that has such a release.
- **Nightly patch release:** [`nightly-patch-release.yaml`](.github/workflows/nightly-patch-release.yaml) runs every
  night (02:17 UTC) and can be started by hand (`dry_run` is on by default and only reports in the run summary what it
  would do). If `go.mod`, `go.sum` or the `Dockerfile` changed since the newest stable tag, it releases the next patch
  version from the head of `main`. Changes of `cmd/`, `internal/`, `testdata/`, `charts/` and `.github/` do not trigger
  a release, but a dependency release contains them if they were merged since the last release. It does nothing as long
  as there is no stable tag (prereleases are ignored).

Release tags have to be `vX.Y.Z` (or `vX.Y.Z-rc.1` for a prerelease, valid SemVer without build metadata); a pushed tag
of another form such as `v1` or `v1.2.3-rc..1` fails in the first job and publishes nothing. So does a stable tag that
is older than the newest release (for example a re-run of an older tag run), because it would overwrite the shared
image tags `X.Y` and `latest`.

Safeguards against two releases of the same version or an older release overwriting a newer one (the image tags `X.Y`
and `latest` are shared by several versions): all release runs, tag pushes and nightly releases alike, share one lock
and never publish at the same time. A nightly release refuses to publish when a tag of its version exists or when a
newer stable release appeared after the plan was made. This is checked at the start, again right before the image is
pushed, and again before the release is created. The release is only created when no tag of that version exists, and
afterwards its tag has to point to the built commit. A nightly release does not move the `main` image tag.

Renovate merges patch and digest updates of the Go modules and the `Dockerfile`, and all GitHub Actions updates, three
days after their release once the checks pass. Minor and major updates of dependencies stay manual.

### Image Scanning and Signing

Every image that is pushed (releases and `main`) is scanned and signed; pull request images are not pushed.

- **Trivy scan before the push:** the image is built once, scanned (operating system packages and the Go modules inside
  the binary) and only pushed when the scan passes. The build fails on `HIGH` and `CRITICAL` vulnerabilities that
  already have a fixed version. Pull requests are only reported, so the update that fixes a finding can still be
  merged. A finding that has to be accepted goes into `.trivyignore` with a comment and an expiry date (`CVE-...
  exp:2026-12-31`). The scan covers the `linux/amd64` image; the `linux/arm64` image is built from the same source,
  `go.sum` and Go version.
- **Cosign keyless signature:** after the push the digest of the multi-arch image is signed with the identity of the
  workflow (GitHub OIDC, recorded in the public Rekor log) and verified in the same run. There is no key or secret to
  manage.
- **Pinned scan tools:** `trivy-action` and `cosign-installer` are pinned to commit SHAs (most `trivy-action` tags were
  rewritten to malicious commits in March 2026). The Trivy version is set once in `SCANNER_TRIVY_VERSION` in `ci.yaml`;
  Renovate updates it three days after release.

Verify an image before using it:

```bash
cosign verify \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github\.com/steadforce/eso-keepass-webhook/\.github/workflows/ci\.yaml@' \
  ghcr.io/steadforce/eso-keepass-webhook:X.Y.Z
```

### SBOM

Every pushed image gets a CycloneDX SBOM (JSON) of its operating system packages and the Go modules and Go version of
the binary.

- **Signed attestation on the image:** attached to the image digest with `cosign attest` (same identity as the
  signature):

  ```bash
  cosign verify-attestation --type cyclonedx \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com \
    --certificate-identity-regexp '^https://github\.com/steadforce/eso-keepass-webhook/\.github/workflows/ci\.yaml@' \
    ghcr.io/steadforce/eso-keepass-webhook:X.Y.Z | jq -r '.payload | @base64d | fromjson | .predicate' > sbom.cdx.json
  ```

- **Asset of the GitHub release:** `eso-keepass-webhook-<version>.cdx.json`.
- Scan it later for new vulnerabilities: `trivy sbom sbom.cdx.json`.

## License

Copyright (c) 2026 Steadforce GmbH. [MIT License](LICENSE) (`MIT`).

The webhook, its container image and its Helm chart are licensed under the MIT License. Up to and including `v0.1.2`
the repository declared Apache-2.0, and the releases after that, up to the change to the MIT License, are GPL-3.0-only:
the Python service needed [pykeepass](https://github.com/libkeepass/pykeepass) (GPL-3.0). It is written in Go now and
uses [gokeepasslib](https://github.com/tobischo/gokeepasslib) (MIT). Every release keeps the license it was published
with; the `LICENSE` file at the release tag shows which one that is.

### Third-Party Components

The container image also contains software of other projects under their own licenses:

- **Go runtime and modules** compiled into the binary: the license texts are in `/licenses/third-party/` (the Go
  runtime, `gokeepasslib` and `argon2` under MIT or BSD-style licenses, and `golang.org/x/crypto` and
  `golang.org/x/sys` under BSD-3-Clause). The build fails if a module has no license file.
- **Debian packages** of the [distroless static base image](https://github.com/GoogleContainerTools/distroless), pinned
  by digest in the `Dockerfile` (`base-files`, `ca-certificates`, `media-types`, `netbase` and `tzdata`): the license
  texts are in `/usr/share/doc/<package>/copyright` and the installed packages are listed in `/var/lib/dpkg/status.d/`.
  Their source code is available from Debian at <https://sources.debian.org/> and <https://snapshot.debian.org/>.
- **SBOM:** every release has a CycloneDX bill of materials of the image attached
  (`eso-keepass-webhook-<version>.cdx.json`).

## Contributors

Alfred Schmid and Peter Sammer.
