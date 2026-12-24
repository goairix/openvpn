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

build:
	go build ./cmd/openvpn-admin ./cmd/openvpn-gateway

wire:
	PATH="$$PATH:$$(go env GOPATH)/bin" wire ./internal/di
