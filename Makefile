.phony: build
build:
	./build.bash
	./Documentation/MANPAGE-render.bash

.phony: test
test:
	./test.bash

.phony: root_test
root_test:
	./build.bash

# Need to use TMPDIR=/var/tmp as TestOverlay fails on tmpfs.
# sudo would drop GODEBUG, which can turn FIPS mode off.
	cd tests/root_test && go test -c && sudo TMPDIR=/var/tmp GODEBUG="$$GODEBUG" ./root_test.test -test.v

	cd tests/cli && go test -c && sudo GODEBUG="$$GODEBUG" ./cli.test -test.v -test.run=TestDirectMount

.phony: format
format:
	go fmt ./...

# Keep in sync with uninstall!
.phony: install
install:
	install -Dm755 -t "$(DESTDIR)/usr/bin/" gocryptfs
	install -Dm644 -t "$(DESTDIR)/usr/share/man/man1/" Documentation/gocryptfs.1
	install -Dm644 -t "$(DESTDIR)/usr/share/licenses/gocryptfs" LICENSE

.phony: uninstall
uninstall:
	rm -f "$(DESTDIR)/usr/bin/gocryptfs"
	rm -f "$(DESTDIR)/usr/share/man/man1/gocryptfs.1"
	rm -f "$(DESTDIR)/usr/share/licenses/gocryptfs/LICENSE"

# ci builds as docker/Dockerfile does, so it needs the Go from the trustedkeep/builder image.
ci: export GOFIPS140 = $(shell sed -n 's/^ENV GOFIPS140=//p' docker/Dockerfile)
ci: export GOTOOLCHAIN = local
ci: export CGO_ENABLED = 0
.phony: ci
ci:
	@test -n "$$GOFIPS140" || { echo "ci: no ENV GOFIPS140 in docker/Dockerfile"; exit 1; }
	uname -a ; go version ; openssl version
	df -Th / /tmp /var/tmp

	./build-without-openssl.bash
	./build.bash
# Every TKFS mount calls mlockall, which fails under Ubuntu's default 8 MiB memlock limit.
	sudo prlimit --pid $$$$ --memlock=unlimited:unlimited && ./test.bash
	make root_test
	./crossbuild.bash

	echo "Rebuild with locked dependencies"
	# Download dependencies to "vendor" directory
	go mod vendor
	# Delete global cache
	go clean -modcache
	# GOPROXY=off makes sure we fail instead of making network requests
	# (we should not need any!)
	# "-mod=vendor" is required for Go 1.13
	GOPROXY=off ./build.bash -mod=vendor
	# Delete "vendor" dir
	rm -R vendor

# TKFS packaging, TARGETARCH and DEBUG_BUILD pass through to the scripts.
# PUSH=true makes the package targets also upload to S3.
# build is upstream's: its lowercase .phony doesn't count, and the build/ directory would satisfy it.
.PHONY: build help clean image amd_image arm_image amd_os_packages arm_os_packages all_os_packages

PUSH ?= false
ifneq ($(strip $(PUSH)),true)
ifneq ($(strip $(PUSH)),false)
$(error PUSH is "$(PUSH)": set it to true or false)
endif
endif
PUSH_FLAG := $(if $(filter true,$(PUSH)),-push)

help:  ## Show this help
	@grep -E '^([a-zA-Z_-]+):.*## ' $(MAKEFILE_LIST) | awk -F ':.*## ' '{printf "%-20s %s\n", $$1, $$2}'

clean:  ## Remove the packages in output/
	@rm -rf output/

image:  ## Build container image
	@./docker/build_images.sh

amd_image:  ## Build container image for amd_os_packages
	@TARGETARCH=amd64 ./docker/build_images.sh

arm_image:  ## Build container image for arm_os_packages
	@TARGETARCH=arm64 ./docker/build_images.sh

amd_os_packages:  ## Build OS packages: rpm + deb
	@TARGETARCH=amd64 ./build/make_os_packages.sh $(PUSH_FLAG)

arm_os_packages:  ## Build OS packages: rpm + deb
	@TARGETARCH=arm64 ./build/make_os_packages.sh $(PUSH_FLAG)

# Both architectures are packaged before either is uploaded.
all_os_packages:  ## Build both images, then both architectures' OS packages
ifneq ($(PUSH_FLAG),)
	@[ "$(DEBUG_BUILD)" = false ] || { echo >&2 "PUSH=true needs DEBUG_BUILD=false: a debug build is never uploaded"; exit 1; }
endif
	@$(MAKE) --no-print-directory amd_image
	@$(MAKE) --no-print-directory arm_image
	@$(MAKE) --no-print-directory amd_os_packages PUSH=false
	@$(MAKE) --no-print-directory arm_os_packages PUSH=false
ifneq ($(PUSH_FLAG),)
	@TARGETARCH=amd64 ./build/make_os_packages.sh -upload-only
	@TARGETARCH=arm64 ./build/make_os_packages.sh -upload-only
endif
