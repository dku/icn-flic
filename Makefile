SHELL := /bin/bash
ROOT := $(CURDIR)
CPP_BUILD := $(ROOT)/build/cpp
GO_BIN := $(ROOT)/build/bin

.PHONY: all cpp go test matrix interop clean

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

test: cpp go
	cd $(CPP_BUILD) && ctest --output-on-failure
	cd $(ROOT)/ndn-go && go test ./...

matrix: all
	$(ROOT)/interop/matrix.py

interop: all
	$(ROOT)/interop/run.sh

clean:
	rm -rf $(ROOT)/build $(ROOT)/interop/work
