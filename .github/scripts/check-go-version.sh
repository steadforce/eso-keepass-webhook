#!/usr/bin/env bash
# Fails when the Go compiler of this job is not the Go version that builds the image (the tag of the build image in the Dockerfile).
# Run from the repository root with GOTOOLCHAIN=local.
set -euo pipefail
image=$(sed -n 's/^FROM .*golang:\([0-9][0-9.]*\)-alpine@sha256:.*/\1/p' Dockerfile)
if [[ -z "$image" ]]; then
  echo "The Dockerfile has no FROM line of the form golang:X.Y.Z-alpine@sha256:..." >&2
  exit 1
fi
tests=$(go env GOVERSION)
# The go line of go.mod is the minimum version and may stay below the compiler (it also sets the language version and the
# GODEBUG defaults, so raising it is a decision of its own). With GOTOOLCHAIN=local the go command itself fails when
# go.mod requires a newer Go than the compiler; `go list` triggers that check.
minimum=$(go list -m -f '{{.GoVersion}}')
echo "Dockerfile: ${image}, tests: ${tests#go}, go.mod minimum: ${minimum}"
if [[ "go${image}" != "$tests" ]]; then
  echo "The image is built with Go ${image}, but the tests run with ${tests#go}: raise both together." >&2
  exit 1
fi
