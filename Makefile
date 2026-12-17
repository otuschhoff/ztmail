.PHONY: build build-one test fmt-check fuzz lint lint-report

BUILD_TIME ?= $(shell date -u +%Y%m%d-%H%M%S)
COMMIT_SHA ?= $(shell git rev-parse HEAD | cut -c1-7)
TARGET_OS ?= linux
TARGET_ARCH ?= amd64
TEST_SHUFFLE ?= on
FUZZ_TIME ?= 15s
OUTPUT ?= dist/ztmail-$(TARGET_OS)-$(TARGET_ARCH)$(if $(filter windows,$(TARGET_OS)),.exe)
LDFLAGS = -X main.buildTime=$(BUILD_TIME) -X main.commitSHA=$(COMMIT_SHA)

build:
	@set -eu; \
	for os in linux windows darwin; do \
		for arch in amd64 arm64; do \
			$(MAKE) --no-print-directory build-one TARGET_OS=$$os TARGET_ARCH=$$arch \
				BUILD_TIME="$(BUILD_TIME)" COMMIT_SHA="$(COMMIT_SHA)"; \
		done; \
	done

build-one:
	@test -n "$(BUILD_TIME)" && test -n "$(COMMIT_SHA)" || { echo "Build time and commit SHA are required" >&2; exit 1; }
	mkdir -p "$(dir $(OUTPUT))"
	CGO_ENABLED=0 GOOS=$(TARGET_OS) GOARCH=$(TARGET_ARCH) go build ./...
	cd cmd/ztmail && CGO_ENABLED=0 GOOS=$(TARGET_OS) GOARCH=$(TARGET_ARCH) go build -trimpath -ldflags "$(LDFLAGS)" -o "$(abspath $(OUTPUT))" .

fmt-check:
	bash .github/scripts/check-format.sh

dist/lint/golangci-lint: .custom-gcl.yml .github/scripts/lint.sh Makefile go.mod cmd/ztmail/go.mod
	mkdir -p dist/lint
	GOOS= GOARCH= GOTOOLCHAIN=$$(go env GOVERSION) go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.15.0 custom

lint: dist/lint/golangci-lint
	bash .github/scripts/lint.sh gate

lint-report: dist/lint/golangci-lint
	bash .github/scripts/lint.sh report

test: fmt-check lint
	bash .github/scripts/release-notes-test.sh
	go test -race -shuffle=$(TEST_SHUFFLE) ./...
	cd cmd/ztmail && go test -race -shuffle=$(TEST_SHUFFLE) ./...
	go vet ./...
	cd cmd/ztmail && go vet ./...

fuzz:
	@set -eu; for target in FuzzMessagePreparation FuzzEnvelopeAddressRoundTrip; do \
		go test -run='^$$' -fuzz="^$$target$$" -fuzztime=$(FUZZ_TIME) -parallel=2 ./rfc5322; \
	done
	@set -eu; for target in FuzzDomainFormatting FuzzReportJSONSchema; do \
		(cd cmd/ztmail && go test -run='^$$' -fuzz="^$$target$$" -fuzztime=$(FUZZ_TIME) -parallel=2 ./internal/report); \
	done
