FROM golang:1.24-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /bulwark-responder ./cmd/bulwark-responder

FROM debian:bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends nftables ca-certificates \
 && rm -rf /var/lib/apt/lists/*
COPY --from=build /bulwark-responder /usr/local/bin/bulwark-responder
HEALTHCHECK --interval=5s --timeout=3s --retries=12 CMD ["bulwark-responder", "ctl", "health"]
ENTRYPOINT ["bulwark-responder"]
