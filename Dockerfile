FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
# TARGETARCH is set automatically when using BuildKit
ARG TARGETARCH
COPY .bin/linux-${TARGETARCH}/traefik-forward-auth /bin/traefik-forward-auth
EXPOSE 4181 2112
ENTRYPOINT ["/bin/traefik-forward-auth"]
HEALTHCHECK --interval=60s --timeout=10s --start-period=5s --retries=3 CMD ["/bin/traefik-forward-auth", "healthcheck"]
