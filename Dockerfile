# Parameterised service image (T0.2, see docs/adr/0004-dockerfile-builder-toolchain.md).
# Build one service with:
#   docker build --build-arg SERVICE=api-server -t nightjar-api-server .
# SERVICE is required (no default) and must name a directory under cmd/.
# CI hardcodes the service list in its matrix; never pass event input here.
ARG SERVICE
ARG BUILDER_IMAGE=golang:1.27.5-bookworm
ARG RUNTIME_IMAGE=gcr.io/distroless/static-debian13:nonroot

FROM ${BUILDER_IMAGE} AS build
ARG SERVICE
WORKDIR /src
RUN test -n "${SERVICE}" || (echo "SERVICE build-arg is required, e.g. --build-arg SERVICE=api-server" && exit 1)
COPY go.mod ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH:-amd64} go build -trimpath -ldflags="-s -w" -o /out/service ./cmd/${SERVICE}

FROM ${RUNTIME_IMAGE} AS runtime
COPY --from=build /out/service /service
USER nonroot:nonroot
ENTRYPOINT ["/service"]
