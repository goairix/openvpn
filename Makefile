SHELL := /bin/bash

.PHONY: test test-race vet build wire fmt

fmt:
	gofmt -w cmd internal deploy

test:
	go test ./...

test-race:
	go test -race ./...

vet:
	go vet ./...

BUILD_PKG := github.com/goairix/openvpn/internal/infrastructure/pkg/buildinfo
BUILD_VERSION ?= 1.2.1
BUILD_COMMIT ?= $(shell git rev-parse --short HEAD 2>/dev/null)
BUILD_TIME ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
BUILD_LDFLAGS := -s -w \
	$(if $(BUILD_VERSION),-X $(BUILD_PKG).Version=$(BUILD_VERSION)) \
	$(if $(BUILD_COMMIT),-X $(BUILD_PKG).Commit=$(BUILD_COMMIT)) \
	$(if $(BUILD_TIME),-X $(BUILD_PKG).BuildTime=$(BUILD_TIME))

build:
	go build -trimpath -ldflags "$(BUILD_LDFLAGS)" ./cmd/openvpn-admin
	go build -trimpath -ldflags "$(BUILD_LDFLAGS)" ./cmd/openvpn-gateway
	go build -trimpath -ldflags "$(BUILD_LDFLAGS)" ./cmd/openvpn-sync

wire:
	PATH="$$PATH:$$(go env GOPATH)/bin" wire ./internal/di
