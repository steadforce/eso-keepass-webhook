# syntax=docker/dockerfile:1

# Runs on the build host for every target platform: Go cross-compiles, so multi-arch builds need no emulation.
# The tag names the Go patch version that compiles the binary (the digest pins the exact image). Renovate raises both together.
FROM --platform=$BUILDPLATFORM golang:1.26.12-alpine@sha256:4d2cf55d41880773be5cf6ad35fbdd53d3555d44e476a7892594482eac973bbe AS build

ARG TARGETOS TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download && go mod verify

COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 GOOS="$TARGETOS" GOARCH="$TARGETARCH" \
    go build -trimpath -ldflags="-s -w" -o /out/eso-keepass-webhook ./cmd/eso-keepass-webhook

# The binary contains the Go runtime and the modules below, so their license texts travel with the image.
# A module without a license file stops the build.
RUN mkdir -p /out/third-party \
 && cp "$(go env GOROOT)/LICENSE" /out/third-party/LICENSE.go \
 && go list -deps -f '{{with .Module}}{{if not .Main}}{{.Path}} {{.Dir}}{{end}}{{end}}' ./cmd/eso-keepass-webhook | sort -u | \
    while read -r path dir; do \
      files=$(find "$dir" -maxdepth 1 -type f \( -iname 'LICENSE*' -o -iname 'COPYING*' -o -iname 'NOTICE*' \)); \
      [ -n "$files" ] || { echo "no license file in $path" >&2; exit 1; }; \
      mkdir -p "/out/third-party/$path"; \
      for f in $files; do cp "$f" "/out/third-party/$path/"; done; \
    done

FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
COPY --from=build /out/eso-keepass-webhook /eso-keepass-webhook
# The license text and the copyright notice travel with the image (the MIT License requires it), and so do the licenses of the libraries inside the binary
COPY LICENSE /licenses/LICENSE
COPY NOTICE /licenses/NOTICE
COPY --from=build /out/third-party /licenses/third-party
EXPOSE 8080
ENTRYPOINT ["/eso-keepass-webhook"]
