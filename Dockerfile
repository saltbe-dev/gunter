# Gunter in a container of its own, as Brine runs it. See docs/brine-contract.md.
# Build:  docker build --build-arg VERSION=vX.Y.Z -t gunter:vX.Y.Z .
FROM golang:1.24-alpine AS build
WORKDIR /src
COPY . .
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /gunter ./cmd/gunter

# Alpine + git (the fix flow makes branches and worktrees). No container
# runtime, ever. Runs unprivileged; Brine runs it with --user set to the
# owner of the project files. Stdio MCP servers that need node or python
# need an image derived from this one.
FROM alpine:3.20
RUN apk add --no-cache git ca-certificates \
 && adduser -D -h /home/gunter gunter
COPY --from=build /gunter /usr/local/bin/gunter
ENV GUNTER_HOME=/home/gunter/.gunter
USER gunter
EXPOSE 8930
ENTRYPOINT ["/usr/local/bin/gunter"]
CMD ["serve"]
