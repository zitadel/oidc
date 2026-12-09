# Builds the conformance OP. The build context is the repository root.
FROM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -o /conformance-op ./conformance/op

FROM alpine:3
COPY --from=build /conformance-op /conformance-op
EXPOSE 9998
ENTRYPOINT ["/conformance-op"]
