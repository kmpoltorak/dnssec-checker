VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
PLATFORMS := linux/amd64 linux/arm64 darwin/amd64 darwin/arm64

.PHONY: release

# dist/dnssec-checker_<version>_<os>_<arch>.tar.gz (binary, README, LICENSE) and checksums.txt
release:
	@set -e; for p in $(PLATFORMS); do \
		os=$${p%/*}; arch=$${p#*/}; name=dnssec-checker_$(VERSION)_$${os}_$$arch; \
		echo "building $$name"; mkdir -p dist/$$name; \
		GOOS=$$os GOARCH=$$arch CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=$(VERSION)" -o dist/$$name/dnssec-checker ./cmd/dnssec-checker; \
		cp README.md LICENSE dist/$$name/; tar -C dist -czf dist/$$name.tar.gz $$name; \
	done
	cd dist && (command -v sha256sum >/dev/null && sha256sum *_$(VERSION)_*.tar.gz || shasum -a 256 *_$(VERSION)_*.tar.gz) > checksums.txt
