SHELL := /bin/bash
ROOT := $(CURDIR)
CPP_BUILD := $(ROOT)/build/cpp
GO_BIN := $(ROOT)/build/bin

.PHONY: all cpp go clj-test test matrix interop clean

all: cpp go

cpp:
	cmake -S $(ROOT)/ndn-cxx -B $(CPP_BUILD) -DCMAKE_BUILD_TYPE=Release
	cmake --build $(CPP_BUILD) -j

go:
	mkdir -p $(GO_BIN)
	cd $(ROOT)/ndn-go && go build -o $(GO_BIN)/flic-put ./cmd/flic-put
	cd $(ROOT)/ndn-go && go build -o $(GO_BIN)/flic-get ./cmd/flic-get
	cd $(ROOT)/ndn-go && go build -o $(GO_BIN)/flic-serve ./cmd/flic-serve
	cd $(ROOT)/ndn-go && go build -o $(GO_BIN)/flic-dump ./cmd/flic-dump

clj-test:
	cd $(ROOT)/clj && JAVA_HOME="$${JAVA_HOME:-/opt/homebrew/opt/openjdk}" \
	  PATH="$${JAVA_HOME:-/opt/homebrew/opt/openjdk}/bin:$$PATH" clojure -M:test

test: cpp go
	cd $(CPP_BUILD) && ctest --output-on-failure
	cd $(ROOT)/ndn-go && go test ./...
	@if command -v clojure >/dev/null 2>&1 || [[ -x /opt/homebrew/opt/openjdk/bin/java && -x /opt/homebrew/bin/clojure ]]; then \
	  $(MAKE) clj-test; \
	else \
	  echo "SKIP: clojure CLI not found (no clj tests)"; \
	fi

matrix: all
	$(ROOT)/interop/matrix.py

interop: all
	$(ROOT)/interop/run.sh

clean:
	rm -rf $(ROOT)/build $(ROOT)/interop/work
