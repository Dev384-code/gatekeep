FROM golang:1.27.3 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /bulwark ./cmd/bulwark
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /bulwark /bulwark
ENTRYPOINT ["/bulwark"]
CMD ["-config", "/etc/bulwark/bulwark.yaml"]
