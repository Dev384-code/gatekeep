FROM golang:1.27.5 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /bulwark ./cmd/bulwark && mkdir /data
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /bulwark /bulwark
COPY --from=build --chown=nonroot:nonroot /data /data
ENTRYPOINT ["/bulwark"]
CMD ["-config", "/etc/bulwark/bulwark.yaml"]
