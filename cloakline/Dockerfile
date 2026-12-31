FROM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum* ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/cloakline ./cmd/cloakline

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/cloakline /cloakline
COPY configs /configs
# TLS inspection belongs on the machine that runs the AI tools, not here.
ENV CLOAKLINE_INSPECT=off
# 4001 is the admin listener. It stays on loopback inside the container unless
# CLOAKLINE_ADMIN_LISTEN says otherwise.
EXPOSE 4000 4001
USER nonroot:nonroot
ENTRYPOINT ["/cloakline", "--config", "/configs"]
