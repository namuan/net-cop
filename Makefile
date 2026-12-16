PROJECT := NetCop.xcodeproj
SCHEME := NetCop
UI_SCHEME := NetCopViewer
CONFIGURATION ?= Debug
DESTINATION := platform=macOS
SDKROOT := $(shell xcrun --show-sdk-path)
DERIVED_DATA ?= build/DerivedData
APP := $(DERIVED_DATA)/Build/Products/$(CONFIGURATION)/netcop
UI_APP := $(DERIVED_DATA)/Build/Products/$(CONFIGURATION)/NetCop.app
TEST_BINARY := $(DERIVED_DATA)/FlowTests
UI_TEST_BINARY := $(DERIVED_DATA)/TrafficFlowTests
LOG := $(HOME)/Library/Logs/NetCop/netcop.log

.PHONY: help generate build ui-build ui monitor test capture logs clean

help:
	@printf '%s\n' \
	  'make generate  Generate the Xcode project from project.yml' \
	  'make build     Build the netcop command-line tool' \
	  'make ui-build  Build the NetCop traffic viewer' \
	  'make ui        Build and open NetCop with automatic capture' \
	  'make monitor   Alias for make ui' \
	  'make test      Test flow aggregation and the traffic viewer parser' \
	  'make capture   Build and run packet capture with sudo' \
	  'make logs      Follow the rotating capture log' \
	  'make clean     Remove build artifacts'

generate:
	xcodegen generate

build: generate
	xcodebuild -project $(PROJECT) -scheme $(SCHEME) -configuration $(CONFIGURATION) -destination '$(DESTINATION)' -derivedDataPath $(DERIVED_DATA) build

ui-build: generate
	xcodebuild -project $(PROJECT) -scheme $(UI_SCHEME) -configuration $(CONFIGURATION) -destination '$(DESTINATION)' -derivedDataPath $(DERIVED_DATA) build

ui: ui-build
	open $(UI_APP)

monitor: ui

test:
	mkdir -p $(DERIVED_DATA)
	xcrun clang -std=c11 -isysroot '$(SDKROOT)' -I'$(SDKROOT)/usr/include/pcap' -pthread Tests/FlowTests.c -lpcap -o $(TEST_BINARY)
	$(TEST_BINARY)
	xcrun swiftc NetCop/TrafficFlow.swift NetCop/TrafficLogStore.swift Tests/TrafficFlowTests.swift -o $(UI_TEST_BINARY)
	$(UI_TEST_BINARY)

capture: build
	sudo $(APP)

logs:
	tail -F $(LOG)

clean:
	rm -rf $(DERIVED_DATA)
