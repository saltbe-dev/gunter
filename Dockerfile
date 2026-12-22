# Gunter in a container of its own, as Brine runs it (Phase 1.5).
# Build:  docker build -t gunter .
# Run:    see docs/bridge.md (Brine mounts a private volume at /home/nonroot/.gunter).
FROM golang:1.24 AS build
WORKDIR /src
COPY . .
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /gunter ./cmd/gunter

# No shell, no package manager, runs as an unprivileged user. Stdio MCP
# servers that need a runtime (node, python) need an image derived from one
# that has it.
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /gunter /usr/local/bin/gunter
ENV GUNTER_HOME=/home/nonroot/.gunter
EXPOSE 8930
ENTRYPOINT ["/usr/local/bin/gunter"]
CMD ["serve"]
