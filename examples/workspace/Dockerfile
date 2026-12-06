# Owner-built tooling example; review the resulting immutable image ID.
# These public image pulls happen at owner build time, never as a runtime fallback.
FROM golang:1.27.4 AS compiler
FROM busybox:1.37.0
COPY --from=compiler --chmod=0755 /usr/local/go /opt/go
ENV PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
USER 65534:65534
WORKDIR /work
