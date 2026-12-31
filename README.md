# ICN-FLIC

A working implementation of **File-Like ICN Collections (FLIC)**,
following **draft-irtf-icnrg-flic-07** (March 2025), for three NDN stacks:

* **ndn-cxx** (C++17): `libndn-flic` plus `flic-put`, `flic-get`, `flic-dump`.
* **ndn-go / NDNd** (Go): package `github.com/dku/icn-flic/ndn-go` plus the same
  command-line tools and a `flic-serve` producer.
* **icn-clj** (Clojure): `clj/` module with `flic.codec`, `flic.builder`,
  `flic.consumer`, `flic.crypto` namespaces plus the same command-line tools.
  Pure functions over plain data, in the style of the icn-clj platform.

The three implementations are wire-compatible.  With identical build options
they produce **byte-identical object stores**, and each can fetch, decrypt,
and reconstruct collections produced by the others.

The Go implementation targets `github.com/named-data/ndnd` v1.5.3.  The old
`github.com/named-data/ndn-go` repository is now published as `ndnd`; that is
the "ndn-go" implementation used here.  The Clojure implementation depends on
`github.com/dku/icn-clj` (pinned in `clj/deps.edn`), using its `icn-clj.tlv`
namespace only; FLIC keeps its own typed name components, so no changes to
icn-clj are required.

## Documentation

* [Implementation report](docs/implementation-report.md)
* [NDN-FLIC/1 wire profile](PROFILE.md)

## Status

Implemented and tested:

* Manifest model: `NodeData`, `Node`, `HashGroup`, `GroupData`, `Ptrs`,
  `AnnotatedPtrs`, pointer blocks, `Pad`, vendor TLVs.
* Name constructors: `HashSchema`, `PrefixSchema`, `SegmentedSchema`
  (including `StartSegmentId` and `SegmentIdAnnotation`), with NcDef
  inheritance down a branch.
* Pointer annotations: `SizeAnnotation`, `SegmentIdAnnotation`,
  `LinkAnnotation`.
* Metadata: `SubtreeSize`, `SubtreeDigest`, `LeafSize`, `LeafDigest`,
  locators.
* Builder: signed root, leaf-only tree, configurable fan-out, segmented or
  prefix naming, optional sizes/digests, SHA-256 digests.
* Consumer: pre-order traversal, implicit-digest verification, subtree/leaf
  digest verification, size verification, duplicate-object caching.
* AEAD manifest encryption: AES-128-GCM and AES-256-GCM, per-manifest
  `SecurityCtx`/`AuthTag`, in-place `EncryptedNode` layout.
* NDN integration: C++ `FaceFetcher`, Go `EngineFetcher` and `Serve`,
  producer registration, real Interests by hash name.
* Clojure: `flic.builder`/`flic.consumer`/`flic.codec`/`flic.crypto` as pure
  functions over plain data (immutable state threaded through recursion, a
  fetch function injected at the edge), REPL-friendly, AES-GCM via the JCE,
  and `flic.net` for NFD-style RIB registration, serving, and face-backed
  fetching over icn-clj stream faces.
* Command-line tools for local stores, encryption, serving, and retrieval
  over a forwarder.

Not implemented (see `PROFILE.md` for details):

* RSA-OAEP key transport (parsed, not decrypted).
* AES-CCM modes.
* `BlockHashGroup` (mentioned in Appendix A but absent from the grammar).
* A public seek API (sizes are recorded, so it can be added without a wire
  change).
* Hash-only naming in the builder (the codec and consumer support it, but
  NDNd's `MakeData` rejects an empty Name).

## Layout

```
icn-flic/
  PROFILE.md              NDN-FLIC/1 TLV and adaptation notes
  docs/
    index.md              documentation landing page
    implementation-report.md
  ndn-cxx/                C++ library and tools
    include/ndn-flic/     public headers
    src/                  codec, builder, consumer, face fetcher
    tools/                flic-put, flic-get, flic-dump
    tests/                unit tests
    CMakeLists.txt
  ndn-go/                 Go module github.com/dku/icn-flic/ndn-go
    codec.go, builder.go, consumer.go, crypto.go, ndn.go, store.go
    cmd/                  flic-put, flic-get, flic-serve, flic-dump
    flic_test.go
  clj/                    Clojure module on icn-clj
    src/flic/             tlv, name, data, codec, builder, consumer,
                          crypto, net, store, cli
    test/                 unit tests (clojure -M:test)
    deps.edn
  interop/
    run.sh                local + AEAD + live-forwarder test suite
    ndnd-flic.yml         dedicated ndnd configuration (TCP 7373)
  Makefile
```

## Build

Requirements: C++17 compiler, CMake ≥ 3.20, ndn-cxx 0.9 (development files),
OpenSSL, Go ≥ 1.24, and optionally NDNd v1.5.3 for the network tools.
For the Clojure implementation: a JDK and the Clojure CLI on `PATH` (set
`JAVA_HOME` if `java` is not on `PATH`; `make clj-test` falls back to
`/opt/homebrew/opt/openjdk` on macOS).

```sh
make            # builds C++ (build/cpp) and Go (build/bin)
make test       # CTest + go test + clojure tests (when the CLI is present)
make matrix     # parameter matrix + encryption + tamper rejection
make interop    # the full cross-language test suite (all three implementations)
```

On macOS, `ndn-cxx` is often a single-architecture build.  `CMakeLists.txt`
detects the architecture of `libndn-cxx.dylib` and matches it, so an x86_64
ndn-cxx builds the C++ side as x86_64 even on Apple Silicon.

## Quick start (local store)

```sh
# Build a collection from a file (segmented naming is the default).
build/cpp/bin/flic-put --chunk 4096 --data-prefix /test/data \
  --manifest-prefix /test/mfst input.bin store

# Inspect the root manifest.
build/cpp/bin/flic-dump store/root.data

# Reconstruct and verify.
build/cpp/bin/flic-get store output.bin
```

The same works with the Go tools:

```sh
build/bin/flic-put -chunk 4096 -data-prefix /test/data \
  -manifest-prefix /test/mfst input.bin store-go
build/bin/flic-get store-go output.bin
```

And with the Clojure tools:

```sh
(cd clj && clojure -M:flic-put --chunk 4096 --data-prefix /test/data \
  --manifest-prefix /test/mfst ../input.bin ../store-clj)
(cd clj && clojure -M:flic-get ../store-clj ../output.bin)
(cd clj && clojure -M:flic-dump ../store-clj/root.data)
```

With identical options, the three implementations write byte-identical
stores; `make interop` checks this and the cross-language fetch/decrypt
paths.

`flic-put` writes `root.data`, `objects/<sha256>.data`, and `store.json`.
The object files are keyed by the NDN implicit digest, so a store is also a
trivial content-addressed repository.

## Encrypted collections

```sh
KEY=000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
build/cpp/bin/flic-put --key $KEY --key-num 7 input.bin store-enc
build/bin/flic-get -key $KEY store-enc output.bin
```

Every manifest node (including the root) is encrypted independently with
AES-256-GCM.  The root keeps its publisher signature; child manifests are
authenticated by the hash tree and by each node's AEAD tag.

## Over NDN

Start a dedicated forwarder (the included config listens on TCP 7373 and a
Unix socket):

```sh
ndnd fw run interop/ndnd-flic.yml
```

Serve a store (Go producer):

```sh
build/bin/flic-serve -face unix:///tmp/flic-ndnd.sock store
```

Or with the Clojure producer, which registers its routes with the forwarder
over NFD's RIB protocol and answers Interests from the store:

```sh
(cd clj && clojure -M:flic-serve --face tcp://127.0.0.1:7373 ../store)
```

Fetch the root by name; all other objects are requested by hash:

```sh
# Go consumer
build/bin/flic-get -ndn /test/mfst/seg=9 -face unix:///tmp/flic-ndnd.sock ignored out.bin

# ndn-cxx consumer
build/cpp/bin/flic-get --ndn /test/mfst/seg=9 --face-port 7373 --ignore-hints out.bin

# Clojure consumer
(cd clj && clojure -M:flic-get --ndn /test/mfst/seg=9 \
  --face tcp://127.0.0.1:7373 ../out.bin)
```

`--ignore-hints` is only needed when the collection's locators (for example
`/locator/a`) are not routable in the testbed; the C++ consumer otherwise
sets them as NDN ForwardingHints, as the draft specifies.

## API sketch

C++:

```cpp
#include <ndn-flic/builder.hpp>
#include <ndn-flic/consumer.hpp>

ndn::flic::BuildOptions opts;
opts.dataPrefix = ndn::Name("/example/data");
opts.manifestPrefix = ndn::Name("/example/manifest");
opts.chunkSize = 4096;

ndn::flic::DigestSha256Signer signer;
auto collection = ndn::flic::buildCollection(span(data), opts, signer);

std::map<std::string, ndn::Data> store;
for (const auto& object : collection.objects) {
  store[object.getFullName().toUri()] = object;
}
ndn::flic::Consumer consumer([&](const ndn::Interest& interest) {
  return store.at(interest.getName().toUri());
});
auto output = consumer.fetch(collection.root);
```

Go:

```go
coll, err := flic.Build(data, flic.BuildOptions{
    ChunkSize:               4096,
    DataPrefix:              mustName("/example/data"),
    ManifestPrefix:          mustName("/example/manifest"),
    DataPtrsPerManifest:     32,
    ManifestPtrsPerManifest: 32,
    IncludeSizes:            true,
    IncludeDigests:          true,
}, nil)

store := flic.NewMemoryStore()
for _, wire := range coll.Objects {
    store.Add(wire)
}
out, err := flic.NewConsumer(store, flic.DefaultFetchOptions()).Fetch(coll.Root)
```

## Test results

`make interop` on a 1 MiB input with 4096-byte chunks, 32 data pointers per
leaf and 8 manifest pointers per interior node:

```
== local store interop ==
PASS: stores are byte-identical
PASS: cross-language fetch (both directions)
PASS: Clojure store byte-identical with C++/Go
PASS: Clojure cross-language fetch (both directions)
== build option variants ==
PASS: no sizes/digests
PASS: prefix naming
PASS: empty input
PASS: Clojure no sizes/digests
PASS: Clojure prefix naming
PASS: Clojure empty input
== AEAD manifest encryption interop ==
PASS: AEAD cross-language decrypt (both directions)
PASS: Clojure AEAD cross-decrypt (both directions)
== NDN network interop (ndnd forwarder on 7373) ==
PASS: Go consumer over NDN
PASS: ndn-cxx consumer over NDN
PASS: Clojure consumer over NDN (Go producer)
PASS: Clojure consumer over NDN (Clojure producer)
PASS: ndn-cxx consumer from Clojure producer
PASS: Go consumer from Clojure producer
ALL TESTS PASSED
```

The store contains 256 data objects and 9 manifests.  `diff -r` compares
every object file, `root.data`, and `store.json`; cross-fetches compare the
reconstructed file against the SHA-256 of the input.

`make matrix` runs a wider sweep (`interop/matrix.py`):

* empty input, 1 byte, `chunk=1`, deep chains, prefix naming, no
  sizes/digests, 64 KiB chunks, and a 1 MiB collection;
* for each case, every store file is compared and both cross-fetches must
  reproduce the input;
* encrypted segmented and prefix collections, cross-decrypted in both
  directions, with wrong-key rejection by both consumers;
* corrupted data objects, corrupted manifests, and truncated objects must be
  rejected by both consumers;
* both builders must reject `manifestPtrsPerManifest = 1` with an explicit
  error (the leaf-only tree cannot converge with fanout 1).

Unit tests also inject a Data object with the right name but the wrong
content, forcing the implicit-digest check, and verify that a wrong AEAD key
fails authentication.

## Notes

* Root signature validation is deliberately a caller policy: the C++
  `FetchOptions::validateRoot` callback and the Go `FetchOptions.ValidateRoot`
  hook let an application plug in an ndn-cxx validator or an ndnd trust
  schema.  The command-line tools sign with `DigestSha256` by default so the
  interop fixtures are reproducible; use `--signer default` (C++) or a custom
  `ndn.Signer` (Go) for publisher-key signatures.
* The NDN TLV numbering is a documented local profile (`PROFILE.md`), because
  the draft only registers CCNx type values and NDN TLV type 0 is not
  encodable.
* Manifest segment IDs, tree shape, and signing choices are deterministic, so
  C++, Go, and Clojure produce the same bytes when given the same inputs and
  options.
* The C++ side links against the installed ndn-cxx 0.9.0; the library lives
  outside the ndn-cxx tree but uses only public APIs, so it can be moved into
  `ndn-cxx/src/flic` later without changes.
* The Go side uses `ndnd`'s public `std/ndn`, `std/engine`, and
  `std/security/signer` packages; no forked dependencies.
* The Clojure side is written as pure functions over plain data: the codec,
  builder, and consumer have no side effects, and the consumer injects its
  fetch function, so it runs against a store, a face, or a mock at the REPL.
  It uses only `icn-clj.tlv` from icn-clj; FLIC's typed name components
  (segment `0x32`, implicit digest `0x01`) live in `flic.name`.  Network
  serving uses `flic.net`: an NFD-style RIB registration
  (`/localhost/nfd/rib/register` with a ControlParameters component) and a
  serving loop over an icn-clj TCP or Unix stream face.  Two forwarder
  behaviors are handled explicitly: ndnd caches mgmt responses, so every
  registration carries a randomized ExpirationPeriod to keep the control
  Interest unique, and ndnd's mgmt parser reads the ControlParameters Name
  as raw components (no nested Name TLV).

## License

Original code in this repository is MIT-licensed; see `LICENSE`.  The C++ side
links dynamically against LGPL-3.0 `ndn-cxx`, the Go side imports MIT-licensed
`ndnd`, and the Clojure side depends on MIT-licensed `icn-clj`.
See `THIRD-PARTY.md` for details.
