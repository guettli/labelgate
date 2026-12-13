# Build on the native platform and cross-compile, so multi-arch builds do
# not run the Go compiler under emulation.
FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine3.25 AS build
ARG TARGETOS TARGETARCH VERSION=dev
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /labelgate ./cmd/labelgate

# Static binary on distroless: no shell, no package manager, non-root.
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /labelgate /labelgate
# Numeric, so Kubernetes can check runAsNonRoot (distroless "nonroot").
USER 65532:65532
EXPOSE 8443
ENTRYPOINT ["/labelgate"]
CMD ["-config", "/etc/labelgate/labelgate.yaml"]
