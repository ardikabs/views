# syntax=docker/dockerfile:1

FROM golang:1.27.5-bookworm AS builder

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .

ARG TARGETOS=linux
ARG TARGETARCH=amd64
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags="-s -w" -o /out/coredns ./cmd/coredns

FROM scratch

COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=builder /out/coredns /coredns

EXPOSE 53 53/udp 8053 8080 8181 9153

ENTRYPOINT ["/coredns"]
