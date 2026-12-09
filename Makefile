.PHONY: build test integration compatibility demo-certs fuzz vulncheck

build:
	bash scripts/build.sh

test:
	cd mtlsauthextension && go test ./...
	cd mtlsresourceprocessor && go test ./...

demo-certs:
	bash scripts/demo-certs.sh

# Build first; the integration test then uses exactly that distribution's
# dependency graph, including the Collector's real gRPC and HTTP server stacks.
integration: build
	bash scripts/integration.sh

compatibility:
	@set -e; for version in 0.118.0 0.120.0 0.147.0 0.150.0 0.158.0 0.166.0; do \
		COLLECTOR_VERSION=$$version $(MAKE) integration; \
	done

fuzz:
	bash scripts/fuzz.sh

vulncheck:
	bash scripts/vulncheck.sh
