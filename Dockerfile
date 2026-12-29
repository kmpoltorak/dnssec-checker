# Build a static binary, then run it on a minimal non-root image.
FROM --platform=$BUILDPLATFORM golang:1.27.5 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION= TARGETOS TARGETARCH
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /dnssec-checker ./cmd/dnssec-checker

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /dnssec-checker /dnssec-checker
USER nonroot:nonroot
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --retries=3 CMD ["/dnssec-checker", "health"]
ENTRYPOINT ["/dnssec-checker"]
CMD ["serve", "--listen", ":8080"]
