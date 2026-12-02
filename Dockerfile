FROM golang:1.25-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY *.go ./
COPY web ./web
COPY cmd ./cmd
RUN go vet ./... && GOOS=windows go vet ./cmd/drop && \
    CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/drop . && \
    for t in darwin/arm64 darwin/amd64 linux/amd64 linux/arm64 windows/amd64; do \
      os=${t%/*}; arch=${t#*/}; ext=; [ "$os" = windows ] && ext=.exe; \
      CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath -ldflags="-s -w" -o /out/cli/drop-$os-$arch$ext ./cmd/drop || exit 1; \
    done

FROM scratch
COPY --from=build /out/drop /drop
COPY --from=build /out/cli /cli
USER 10001:10001
ENV DROP_ADDR=:8080 DROP_DATA=/data GOMEMLIMIT=400MiB
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s CMD ["/drop", "-healthcheck"]
ENTRYPOINT ["/drop"]
