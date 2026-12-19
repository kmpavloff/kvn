# The release version lives in the VERSION file (site/README.md); builds
# from the tree are VERSION-dev, tool/release.sh passes the bare version.
VERSION ?= $(shell cat VERSION)-dev
LDFLAGS := -s -w -X kvn/internal/version.Version=$(VERSION)

.PHONY: build agents test check integration integration-clean clean mobile-tools android apple mobile \
	app-assets app-macos app-android app-test presets release site site-image site-push

# CLI for this machine plus agents for both node architectures, side by side
# in bin/ (kvn finds kvn-agent-linux-* next to itself). The CLI is built
# from the core module (core/cmd/kvn): it links the xray engine for the
# admin channel inside VLESS (cmd/kvn in the root module is the same CLI
# over SSH only).
build: agents
	cd core && go build -trimpath -ldflags "$(LDFLAGS)" -o ../bin/kvn ./cmd/kvn

agents:
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/kvn-agent-linux-amd64 ./cmd/kvn-agent
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/kvn-agent-linux-arm64 ./cmd/kvn-agent

test:
	go test ./...

check:
	go vet ./...
	go vet -tags integration ./...
	@test -z "$$(gofmt -l .)" || (gofmt -l .; exit 1)

# Docker integration tests (cmd/kvn, then the invite flow with the client
# core in core/client); need Docker and Internet (apt mirrors, test
# traffic). The VPS image has the provisioner's packages pre-installed, so
# runs after the first reuse the Docker layer cache. xray archives come from
# $KVN_XRAY_CACHE if set (else downloaded once to the user cache dir); the
# containers cannot reach GitHub.
integration:
	go test -tags integration -run TestIntegration -v -timeout 40m ./cmd/kvn
	cd core && go test -tags integration -run TestIntegrationInvite -v -timeout 30m ./client
	cd core && go test -tags integration -run TestIntegrationCore -v -timeout 60m ./kvncore

# Same on a bare image: the provisioner really installs the packages and
# runs apt-get upgrade. Slow (the whole package download every run).
integration-clean:
	KVN_IT_CLEAN=1 go test -tags integration -run TestIntegration -v -timeout 60m ./cmd/kvn
	cd core && go test -tags integration -run TestIntegrationInvite -v -timeout 30m ./client
	cd core && go test -tags integration -run TestIntegrationCore -v -timeout 60m ./kvncore

# Snapshots of the presets built into the app (docs/M5.md, 7): downloads
# the sources (needs the Internet; the normal build and the tests do not)
# and writes core/routing/presets/data/ru-*.txt (committed, with the date
# of the download) and, not committed, build/presets/<id>.txt of the presets
# without a snapshot (ru-blocked-full, ru-direct-ip)
# for the memory test (core/engine, TestPresetMemory).
presets:
	cd core && go run ./cmd/presets -out routing/presets/data -full ../build/presets

# App core bindings (docs/CORE-API.md) into build/mobile (gitignored):
# kvn.aar (package kvncore) for Android; Kvn.xcframework (kvncore) for the
# Apple app and KvnTunnel.xcframework (kvntunnel, engine only) for the
# Apple Network Extension. gomobile and gobind are pinned as tools in
# core/go.mod and built into build/tools. Android needs -checklinkname=0
# (a dependency of xray uses go:linkname; xray's own Android builds pass it).
MOBILE_DIR := build/mobile
MOBILE_LDFLAGS := -s -w -X kvn/internal/version.Version=$(VERSION)
ANDROID_HOME ?= /opt/homebrew/share/android-commandlinetools
ANDROID_NDK_HOME ?= $(ANDROID_HOME)/ndk/28.2.13676358
ANDROID_TARGETS ?= android/arm64,android/amd64
ANDROID_API ?= 24
APPLE_TARGETS ?= macos,ios,iossimulator
# Minimum macOS of the macOS slices, as the app's MACOSX_DEPLOYMENT_TARGET
# (13: the Go runtime's own minimum). Without it the C parts are built for
# the SDK's own version.
MACOS_VERSION ?= 13.0
GOMOBILE := PATH="$(CURDIR)/build/tools:$$PATH" gomobile

mobile-tools:
	mkdir -p $(MOBILE_DIR)
	cd core && go build -o ../build/tools/gomobile golang.org/x/mobile/cmd/gomobile
	cd core && go build -o ../build/tools/gobind golang.org/x/mobile/cmd/gobind

android: mobile-tools
	cd core && ANDROID_HOME="$(ANDROID_HOME)" ANDROID_NDK_HOME="$(ANDROID_NDK_HOME)" $(GOMOBILE) bind \
		-target=$(ANDROID_TARGETS) -androidapi $(ANDROID_API) -trimpath \
		-ldflags='$(MOBILE_LDFLAGS) -checklinkname=0' -o ../$(MOBILE_DIR)/kvn.aar ./kvncore

apple: mobile-tools
	cd core && $(GOMOBILE) bind -target=$(APPLE_TARGETS) -iosversion=15.0 -macosversion=$(MACOS_VERSION) -trimpath \
		-ldflags='$(MOBILE_LDFLAGS)' -o ../$(MOBILE_DIR)/Kvn.xcframework ./kvncore
	cd core && $(GOMOBILE) bind -target=$(APPLE_TARGETS) -iosversion=15.0 -macosversion=$(MACOS_VERSION) -trimpath \
		-ldflags='$(MOBILE_LDFLAGS)' -o ../$(MOBILE_DIR)/KvnTunnel.xcframework ./kvntunnel

mobile: android apple

# The Flutter app (app/, docs/M2.md section 6; app/README.md). The core
# bindings are rebuilt when Go sources are newer; app-assets puts the
# agents (gzip) and, with XRAY=bundle (default), the node's xray archives
# into app/assets/node (gitignored). XRAY=download leaves the archives out:
# the app then downloads them from GitHub when a server is added.
# Outputs: app/build/macos/Build/Products/Release/kvn.app,
# app/build/app/outputs/flutter-apk/app-{arm64-v8a,x86_64}-release.apk.
FLUTTER ?= flutter
# Extra flutter build arguments (tool/release.sh: --build-name, --build-number).
FLUTTER_ARGS ?=
XRAY ?= bundle
CORE_SRC := $(shell find core internal -name '*.go' ! -name '*_test.go') $(wildcard core/routing/presets/data/*) \
	go.mod go.sum core/go.mod core/go.sum

$(MOBILE_DIR)/kvn.aar: $(CORE_SRC)
	$(MAKE) android

$(MOBILE_DIR)/Kvn.xcframework/Info.plist: $(CORE_SRC)
	$(MAKE) apple

app-assets:
	cd app && VERSION=$(VERSION) XRAY=$(XRAY) tool/node_assets.sh

app-macos: $(MOBILE_DIR)/Kvn.xcframework/Info.plist app-assets
	cd app && $(FLUTTER) build macos --release $(FLUTTER_ARGS)

app-android: $(MOBILE_DIR)/kvn.aar app-assets
	cd app && $(FLUTTER) build apk --release --split-per-abi --target-platform android-arm64,android-x64 $(FLUTTER_ARGS)

app-test:
	cd app && $(FLUTTER) analyze && $(FLUTTER) test

# Releases and the download site (site/README.md). tool/release.sh builds
# build/release/<VERSION>/ (clean tree, Android release key); "site"
# generates the site from every build/release/<version>/ into build/site;
# "site-image" builds the nginx image from it, "site-push" also pushes it
# (SITE_IMAGE=<registry>/kvn-site, e.g. localhost:32000/kvn-site).
SITE_OUT ?= build/site
SITE_RELEASES ?= $(shell ls -d build/release/[0-9]* 2>/dev/null)
SITE_IMAGE ?= kvn-site
# The image platform, when the cluster node differs from this machine
# (e.g. SITE_PLATFORM=linux/amd64 on an Apple Silicon Mac).
SITE_PLATFORM ?=
ifndef SITE_TAG
SITE_TAG := $(shell ls build/release 2>/dev/null | grep -E '^[0-9]' | sort -V | tail -1)-$(shell date -u +%Y%m%d-%H%M%S)
endif

release:
	tool/release.sh

site:
	go run ./site -out $(SITE_OUT) $(SITE_RELEASES)

site-image: site
	docker build $(if $(SITE_PLATFORM),--platform $(SITE_PLATFORM)) -t $(SITE_IMAGE):$(SITE_TAG) $(SITE_OUT)
	@echo "image: $(SITE_IMAGE):$(SITE_TAG)"

site-push: site-image
	docker push $(SITE_IMAGE):$(SITE_TAG)

# build/release (published releases, the site's input) is kept.
clean:
	rm -rf bin $(filter-out build/release,$(wildcard build/*))
