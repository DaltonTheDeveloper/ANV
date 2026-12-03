# Owner build only. Review the resolved public base and resulting immutable ID.
# The final stage deliberately has no inherited Node image environment metadata.
FROM node:22-bookworm-slim AS tooling
FROM scratch
COPY --from=tooling / /
ENV PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
