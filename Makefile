BINARY := mercat
PKG := ./cmd/mercat
VERSION ?= $(shell git describe --tags --abbrev=0 2>/dev/null | sed 's/^v//' | awk 'NF{print;f=1} END{if(!f)print "0.2.0"}')
LDFLAGS := -s -w -X github.com/airalabs-hq/mercat/internal/version.Version=$(VERSION)

.PHONY: build vet test test-race bench clean release-binaries

build:
	CGO_ENABLED=0 go build -trimpath -ldflags="$(LDFLAGS)" -o $(BINARY) $(PKG)

vet:
	CGO_ENABLED=0 go vet ./...

test:
	CGO_ENABLED=0 go test -count=1 -v ./...

test-race:
	CGO_ENABLED=1 go test -race -count=1 ./...

bench:
	CGO_ENABLED=0 go test -bench=. -benchmem ./...

clean:
	rm -rf $(BINARY) dist

release-binaries:
	mkdir -p dist
	GOOS=darwin  GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags="$(LDFLAGS)" -o dist/$(BINARY) $(PKG) && tar -czf dist/$(BINARY)_darwin_arm64.tar.gz -C dist $(BINARY) && rm dist/$(BINARY)
	GOOS=darwin  GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags="$(LDFLAGS)" -o dist/$(BINARY) $(PKG) && tar -czf dist/$(BINARY)_darwin_amd64.tar.gz -C dist $(BINARY) && rm dist/$(BINARY)
	GOOS=linux   GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags="$(LDFLAGS)" -o dist/$(BINARY) $(PKG) && tar -czf dist/$(BINARY)_linux_amd64.tar.gz -C dist $(BINARY) && rm dist/$(BINARY)
	GOOS=linux   GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags="$(LDFLAGS)" -o dist/$(BINARY) $(PKG) && tar -czf dist/$(BINARY)_linux_arm64.tar.gz -C dist $(BINARY) && rm dist/$(BINARY)
	GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags="$(LDFLAGS)" -o dist/$(BINARY).exe $(PKG) && zip -jq dist/$(BINARY)_windows_amd64.zip dist/$(BINARY).exe && rm dist/$(BINARY).exe
