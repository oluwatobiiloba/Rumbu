# Build context is the spikes/ module root: docker build -f s5memory/Dockerfile .
FROM golang:1.27.4-bookworm@sha256:ce59b41415e2524ae99926fe1f37ce48ba8c194dcbd2a56a65436cdcefa2bd34 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY harness ./harness
COPY s5memory ./s5memory
RUN CGO_ENABLED=0 go build -trimpath -o /out/s5memory ./s5memory

FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
COPY --from=build /out/s5memory /s5memory
USER nonroot:nonroot
ENTRYPOINT ["/s5memory"]
