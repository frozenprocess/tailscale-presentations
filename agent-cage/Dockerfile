# One image holds every agentcage binary under /bin. Each container picks
# one with its command. Static binaries on scratch: no shell, no package
# manager, nothing for an agent to use but the binary it runs.
ARG GO_VERSION=1.27.4

FROM golang:${GO_VERSION} AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags=-s -o /out/bin/ ./cmd/...
# tsnet needs a writable temporary directory; scratch has none.
RUN mkdir -m 1777 /out/tmp

FROM scratch
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=build /out/ /
USER 65532:65532
