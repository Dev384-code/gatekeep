FROM golang:1.27.5 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /gatekeep ./cmd/gatekeep && mkdir /data
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /gatekeep /gatekeep
COPY --from=build --chown=nonroot:nonroot /data /data
ENTRYPOINT ["/gatekeep"]
CMD ["-config", "/etc/gatekeep/gatekeep.yaml"]
