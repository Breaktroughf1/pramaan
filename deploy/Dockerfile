# syntax=docker/dockerfile:1
FROM golang:1.24 AS build
WORKDIR /src
COPY server/ .
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /out/pramaan ./cmd/pramaan

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/pramaan /usr/local/bin/pramaan
USER nonroot:nonroot
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/pramaan"]
CMD ["serve", "--config", "/etc/pramaan/pramaan.json"]
