# Baseline for local compatibility tests, not a released measurement image.
FROM golang:1.24.13-bookworm AS build
ENV CGO_ENABLED=0
RUN go install github.com/zmap/zgrab2/cmd/zgrab2@v0.1.8
RUN go install github.com/projectdiscovery/httpx/cmd/httpx@v1.7.1
RUN mkdir /provenance && go version -m /go/bin/zgrab2 > /provenance/zgrab2-build.txt \
    && go version -m /go/bin/httpx > /provenance/httpx-build.txt

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
    bash ca-certificates openssl curl jq coreutils grep gawk sed \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /go/bin/zgrab2 /go/bin/httpx /usr/local/bin/
COPY --from=build /provenance /opt/collector/provenance
COPY preflight.sh /opt/collector/preflight.sh
RUN sed -i 's/\r$//' /opt/collector/preflight.sh
WORKDIR /work
CMD ["bash", "/opt/collector/preflight.sh"]
