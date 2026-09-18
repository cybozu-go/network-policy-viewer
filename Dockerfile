# Build the manager binary
FROM ghcr.io/cybozu/golang:1.27.3.2_resolute@sha256:2e42484cb145c45c51065e58a62420b3afa2164ed303062ceb2f7b82e978df20 AS builder

ARG GOPROXY

# Copy the Go Modules manifests
COPY go.mod go.mod
COPY go.sum go.sum
# cache deps before building and copying source so that we don't need to re-download as much
# and so that source changes don't invalidate our downloaded layer
# The netrc secret carries Takumi Guard credentials when built from CI; local builds work without it.
RUN --mount=type=secret,id=netrc,target=/root/.netrc \
    GOPROXY=${GOPROXY} go mod download

# Copy the go source
COPY cmd/cilium-agent-proxy/ cmd/cilium-agent-proxy/
COPY pkg/server/ pkg/server/
COPY Makefile Makefile

# Build
RUN GOPROXY=off make build-proxy

# Compose the manager container
FROM scratch
LABEL org.opencontainers.image.source=https://github.com/cybozu-go/network-policy-viewer

WORKDIR /
COPY bin/download/cilium-dbg /
COPY --from=builder /work/bin/cilium-agent-proxy /

ENTRYPOINT ["/cilium-agent-proxy"]
