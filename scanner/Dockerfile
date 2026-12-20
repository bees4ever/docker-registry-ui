# Scanner for Docker Registry UI: scans registry images with Trivy on a schedule.
FROM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY *.go ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /scanner .

# The Trivy client must match the Trivy server version.
FROM aquasec/trivy:0.76.2
COPY --from=build /scanner /usr/local/bin/scanner
ENV DATA_DIR=/data
VOLUME /data
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s CMD wget -qO- http://127.0.0.1:8080/healthz || exit 1
ENTRYPOINT ["/usr/local/bin/scanner"]
