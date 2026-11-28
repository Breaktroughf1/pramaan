# syntax=docker/dockerfile:1
FROM golang:1.27.4-bookworm@sha256:ce59b41415e2524ae99926fe1f37ce48ba8c194dcbd2a56a65436cdcefa2bd34 AS build
WORKDIR /src
COPY server/ .
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /out/pramaan ./cmd/pramaan

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=build /out/pramaan /usr/local/bin/pramaan
USER nonroot:nonroot
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/pramaan"]
CMD ["serve", "--config", "/etc/pramaan/pramaan.json"]
