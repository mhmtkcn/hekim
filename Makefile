VERSION := $(shell sed -n 's/^const version = "\(.*\)"/\1/p' main.go)
GOFLAGS := -trimpath -ldflags="-s -w"

hekim: *.go
	CGO_ENABLED=0 go build $(GOFLAGS) -o hekim .

test:
	go vet ./...
	go test -count=1 ./...

# Static binaries run on any distribution, glibc or musl.
dist:
	mkdir -p dist
	set -e; for arch in amd64 arm64 386 arm riscv64 ppc64le s390x; do \
		CGO_ENABLED=0 GOOS=linux GOARCH=$$arch go build $(GOFLAGS) -o dist/hekim-$(VERSION)-linux-$$arch . ; \
	done
	cd dist && sha512sum hekim-* > SHA512SUMS

install: hekim
	sh packaging/install.sh ./hekim

clean:
	rm -rf hekim dist

.PHONY: test dist install clean
