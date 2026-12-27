FROM golang:1.24-bookworm AS build

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd/ ./cmd/
COPY LICENSE NOTICE* /src/
ARG NODESENTINEL_VERSION=development
RUN go install github.com/google/go-licenses/v2@v2.0.1 \
    && mkdir -p /out/licenses/third_party \
    && cp LICENSE /out/licenses/ \
    && if [ -f NOTICE ]; then cp NOTICE /out/licenses/; fi \
    && CGO_ENABLED=0 go-licenses save ./cmd/nodesentinel --ignore github.com/TheArchitect998/NodeSentinel --save_path=/out/licenses/third_party/go \
    && CGO_ENABLED=0 go-licenses report ./cmd/nodesentinel --ignore github.com/TheArchitect998/NodeSentinel > /out/licenses/third_party/go-licenses.csv \
    && awk -F, 'toupper($3) ~ /UNKNOWN|GPL|MPL/ { print "License review required: " $0 > "/dev/stderr" }' /out/licenses/third_party/go-licenses.csv \
    && mkdir -p /out/licenses/third_party/go/go-standard-library/vendor \
    && cp /usr/local/go/LICENSE /usr/local/go/PATENTS /out/licenses/third_party/go/go-standard-library/ \
    && cp /usr/local/go/src/vendor/modules.txt /out/licenses/third_party/go/go-standard-library/vendor/ \
    && (cd /usr/local/go/src/vendor && find . -type f \( -name LICENSE -o -name PATENTS \) -exec cp --parents -t /out/licenses/third_party/go/go-standard-library/vendor/ {} +) \
    && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.buildVersion=${NODESENTINEL_VERSION}" -o /out/nodesentinel ./cmd/nodesentinel

FROM debian:bookworm-slim

LABEL org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.source="https://github.com/TheArchitect998/NodeSentinel"

WORKDIR /opt/nodesentinel
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates iputils-ping \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p frontend state \
    && chown 10001:10001 state \
    && chmod 700 state

COPY --from=build /out/nodesentinel /usr/local/bin/nodesentinel
COPY --from=build /out/licenses/ /licenses/
COPY licenses/icons/feather/ /licenses/third_party/icons/feather/
COPY frontend/ frontend/

USER 10001:10001
EXPOSE 8888
CMD ["/usr/local/bin/nodesentinel", "dashboard"]
