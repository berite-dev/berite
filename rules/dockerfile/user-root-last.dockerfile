FROM golang:1.27 AS build
# ok: berite.dockerfile.user-root-last
USER root
RUN go build -o /app .

FROM alpine:3.22
# ok: berite.dockerfile.user-root-last
USER root
RUN apk add --no-cache ca-certificates
# ok: berite.dockerfile.user-root-last
USER app
RUN id
# ruleid: berite.dockerfile.user-root-last
USER 0:0
CMD ["/app"]
