# Pramaan verifier image. Built by .github/workflows/container.yml from the
# Sigstore-verified release archives; nothing is compiled here.
# (deploy/Dockerfile builds the same server from source.)
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab

ARG TARGETOS
ARG TARGETARCH
COPY dist/${TARGETOS}_${TARGETARCH}/pramaan /usr/local/bin/pramaan

LABEL org.opencontainers.image.title="pramaan" \
      org.opencontainers.image.description="Second-factor verifier for Indian payment apps: hardware-attested device binding, transaction signing, passkeys, MPIN and TOTP" \
      org.opencontainers.image.source="https://github.com/Breaktroughf1/pramaan" \
      org.opencontainers.image.licenses="MIT"

USER nonroot:nonroot
WORKDIR /home/nonroot
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/pramaan"]
CMD ["serve", "--config", "/etc/pramaan/pramaan.json"]
