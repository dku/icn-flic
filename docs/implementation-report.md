# ICN-FLIC: A FLIC Implementation for ndn-cxx, NDNd, and icn-clj

Implementation report, December 2026

* Repository: <https://github.com/dku/icn-flic>
* Specification: draft-irtf-icnrg-flic-07 (March 2025)
* Code: roughly 7,700 lines across C++ (2,996), Go (2,851), and Clojure (1,842)

## 1. Summary

This report describes ICN-FLIC, a reference implementation of the IRTF File-Like
ICN Collections (FLIC) draft for three NDN stacks: ndn-cxx (C++17), NDNd (Go,
v1.5.3), and icn-clj (Clojure). FLIC is a manifest-based format for publishing
large objects as collections of content objects in Information-Centric
Networking (ICN): application data is chunked, the chunks are published as
ordinary Data objects, and a signed tree of manifests carries the tree
structure, the chunk digests, and the name construction rules.

The project's central result is not one implementation but the property
shared by all three: with identical build options, the C++ builder, the Go
builder, and the Clojure builder produce **byte-identical object stores**, and
each consumer can fetch, verify, decrypt, and reconstruct collections
published by either of the others, locally and through a live forwarder. The
byte-identity of the produced stores is used as the interoperability
invariant of the whole test suite.

The NDN adaptation is documented in `PROFILE.md` as the wire profile
`NDN-FLIC/1`: FLIC's manifest TLV types are registered in a local type range
(0x100 through 0x142) because the draft only assigns CCNx-relative type
values and NDN TLV type 0 is not encodable; a manifest is identified by the
NDN Data ContentType 1024, replacing the outer Manifest TLV of the draft.

## 2. Background: FLIC in one paragraph

draft-irtf-icnrg-flic-07 defines a manifest tree for File-Like ICN
Collections. A collection is rooted at a signed manifest. Each manifest
carries Node data: an optional subtree size and subtree digest, locators, and
name constructor definitions (NcDefs). The Node groups pointers to child
objects into HashGroups, each with optional GroupData (NcId, start segment
id, leaf or subtree size and digest). Pointers name child objects by hash
(ImplicitSha256Digest), with optional size, segment id, and link annotations.
Three name constructor schemas define how a pointer hash is combined into a
child name: HashSchema (hash only), PrefixSchema (fixed prefix), and
SegmentedSchema (prefix plus segment number). Manifests can be encrypted
(AES-GCM with per-manifest SecurityCtx and AuthTag, or RSA-OAEP key
transport), and each node can be fetched and verified independently.

## 3. Scope

Implemented and tested:

* Manifest model: NodeData, Node, HashGroup, GroupData, Ptrs, AnnotatedPtrs,
  pointer blocks, Pad, and the three name constructor schemas, with NcDef
  inheritance down a branch.
* Pointer annotations: SizeAnnotation, SegmentIdAnnotation, LinkAnnotation.
* Metadata: SubtreeSize, SubtreeDigest, LeafSize, LeafDigest, locators.
* Builder: signed root, leaf-only tree, configurable fan-out, segmented or
  prefix naming, optional sizes and digests.
* Consumer: pre-order traversal, implicit-digest verification, subtree and
  leaf digest verification, size verification, duplicate-object caching.
* AEAD manifest encryption: AES-128-GCM and AES-256-GCM, per-manifest
  SecurityCtx/AuthTag, in-place EncryptedNode layout.
* NDN integration: face-backed fetch and serve for all three
  implementations, RIB registration, retrieval through a live forwarder.
* Command-line tools: flic-put, flic-get, flic-serve (Go and Clojure),
  flic-dump.

Not implemented:

* RSA-OAEP key transport (parsed, not decrypted) and AES-CCM modes.
* BlockHashGroup, which appears in Appendix A but is absent from the
  grammar.
* A public seek API. Sizes are recorded, so it can be added without a wire
  change.
* Hash-only naming in the builder. The codec and consumer support it, but
  NDNd's MakeData rejects an empty Name.

## 4. The NDN adaptation: profile NDN-FLIC/1

The draft is written against CCNx wire conventions; the TLV type values it
assigns (1 through 8 for the manifest payload contexts, 1 through 3 for
pointer types, and so on) are CCNx-relative and cannot be used directly in
NDN, where TLV type 0 is not encodable and low type numbers collide with
packet-level types. NDN-FLIC/1 therefore assigns fresh, stable numbers:

* Manifest payload: SecurityCtx 0x100, Node 0x101, EncryptedNode 0x102,
  AuthTag 0x103.
* SecurityCtx: AeadCtx 0x104, RsaOaepCtx 0x105, KeyNum 0x106, Nonce 0x107,
  AeadMode 0x108, KdfData 0x109, KdfAlg 0x10A, KdfInfo 0x10B, HashAlg 0x10C,
  WrappedKey 0x10D, KeyId 0x10E.
* Node/NodeData: NodeData 0x110, HashGroup 0x111, SubtreeSize 0x112,
  SubtreeDigest 0x113, NcDef 0x114, NcId 0x115, Locators 0x116, Ptrs 0x117,
  AnnotatedPtrs 0x118, PtrBlock 0x119, Ptr 0x11A, GroupData 0x11B, Pad 0x11C.
* Name constructor schemas: HashSchema 0x120, PrefixSchema 0x121,
  SegmentedSchema 0x122, SuffixType 0x123, ProtocolFlags 0x124, Link 0x125.
* GroupData: LeafSize 0x130, LeafDigest 0x131, StartSegmentId 0x132.
* Annotations: SizeAnnotation 0x140, SegmentIdAnnotation 0x141, Vendor 0x142.

Three further adaptation decisions follow the draft's own provisions:

1. **Manifest identification.** Draft Section 3.9.2 allows the outer
   Manifest TLV to be replaced by a protocol-native marker. NDN-FLIC/1 uses
   Data ContentType 1024 (in MetaInfo) for manifests, so a manifest is an
   ordinary NDN Data packet and can be signed, cached, and validated by
   standard tooling. Application data chunks keep ContentType 0 (Blob).
2. **Self-certifying objects.** The default publisher signer is
   DigestSha256 (SignatureType 0, digest over Name through SignatureInfo),
   which makes every object self-certifying and keeps the interop fixtures
   reproducible. A KeyChainSigner (C++) or custom ndn.Signer (Go) is
   available for publisher-key signatures; root validation is deliberately
   a caller policy (FetchOptions::validateRoot / ValidateRoot).
3. **MetaInfo on the wire.** Both ndn-cxx and NDNd emit an empty MetaInfo
   TLV for Blob content (no ContentType element). The Clojure encoder
   matches this exactly, which is required for byte-identical stores.

Names use typed components: segment components carry the manifest segment id
as a minimal big-endian FLIC INTEGER (1 to 8 octets, not the NDN NNI's
1/2/4/8 form) in component type 0x32, and implicit digest components use
type 0x01. The Clojure implementation keeps its own typed-component name
representation (`flic.name`) because icn-clj's name model only has generic
type-8 components.

## 5. Architecture

### 5.1 Manifest model

The codec translates between wire bytes and a plain data model:

* pointer: hash (32 bytes), optional segment-id, size, link.
* group-data: optional NcId, leaf-size, leaf-digest, subtree-size,
  subtree-digest, start-segment-id, locators.
* hash-group: group-data plus pointers.
* node-data: optional subtree-size, subtree-digest, locators, NcDefs.
* node: node-data, hash groups, optional padding.
* manifest: plaintext node, or security context plus encrypted node and
  authentication tag.

Encoding is deterministic: fields are written in a fixed order, present
fields only, integers in minimal-length form. This determinism is what makes
the three implementations' output byte-identical.

### 5.2 Builder

The builder chunks application data, publishes each chunk as a Blob Data
object (named with the data prefix plus segment number under segmented
naming, or with the prefix alone under prefix naming), and then builds a
leaf-only tree of manifests bottom-up. Leaf manifests point to data objects;
interior manifests point to child manifests; the root manifest carries the
full subtree size and digest, the locators, and the two NcDefs (data and
manifest prefixes), and points at the top of the tree. Fan-out for data
pointers and manifest pointers is configurable; manifest fan-out 1 is
rejected explicitly because the leaf-only tree cannot converge with it
(which the C++ builder initially demonstrated by exhausting memory).

### 5.3 Consumer

The consumer walks the tree in pre-order, resolving each group's NcId
against the NcDefs inherited along the branch (group NcId 0 is the implicit
HashSchema). For each pointer it derives the Interest name (schema base plus
segment number where needed, plus the implicit digest component), fetches
the object, verifies the implicit digest against the pointer hash, checks
sizes when present, decrypts encrypted manifests, and recursively processes
child manifests. Subtree digests, leaf digests, and group subtree digests
are verified over the reconstructed byte ranges, so a successful fetch
proves both content integrity and structural integrity. Fetched objects are
cached by digest to avoid re-fetching shared subtrees.

### 5.4 The three implementations

* **ndn-cxx (C++17, ~3,000 lines).** `libndn-flic` uses only public ndn-cxx
  APIs and links the installed ndn-cxx 0.9.0 dynamically. The codec reads
  and writes wire bytes through ndn-cxx TLV encoders; FaceFetcher drives a
  synchronous face for network retrieval. Build system: CMake with an
  Apple-architecture probe, because the installed ndn-cxx is a
  single-architecture (x86_64) build.
* **NDNd (Go, ~2,900 lines).** Module `github.com/dku/icn-flic/ndn-go`, a
  package plus four tools. The codec is a recursive encoder/parser over the
  ndnd wire view; MakeData and the digest signer come from the ndnd std
  packages; EngineFetcher and Serve integrate with the ndnd engine, which
  also performs RIB registration with the forwarder.
* **icn-clj (Clojure, ~1,800 lines).** Written as pure functions over plain
  data, in the style of the icn-clj platform. The codec, builder, and
  consumer have no side effects; the consumer injects its fetch function, so
  it runs against a store, a face, or a mock at the REPL. It depends only on
  the icn-clj TLV namespace (pinned revision), keeps FLIC's typed name
  components in `flic.name`, and implements AES-GCM via the JCE. The network
  layer (`flic.net`) performs NFD-style RIB registration and serves
  Interests over icn-clj TCP or Unix stream faces.

### 5.5 Tools and store format

`flic-put` builds a collection into a store directory, `flic-get`
reconstructs and verifies it, `flic-serve` (Go, Clojure) publishes it over
NDN, and `flic-dump` prints a readable manifest tree. A store directory
holds `root.data`, `objects/<sha256-of-wire>.data`, and `store.json`. The
object files are keyed by the NDN implicit digest, so a store doubles as a
content-addressed repository.

## 6. Network integration

All three implementations fetch through a forwarder: the C++ consumer
expresses Interests over a TCP face, the Go consumer and producer use the
ndnd engine over a Unix or TCP face, and the Clojure implementation opens an
icn-clj stream face. The Clojure producer registers its data and manifest
prefixes with ndnd over the NFD management protocol
(`/localhost/nfd/rib/register` with a ControlParameters component). Two
forwarder behaviors had to be handled explicitly:

* ndnd caches management responses in its content store, so an identical
  register Interest is answered from the cache without creating the route.
  Every registration therefore carries a randomized ExpirationPeriod, which
  keeps the control Interest name unique.
* ndnd's management parser reads the ControlParameters Name field as raw
  name components, not as a nested Name TLV; the registration encodes it
  accordingly.

## 7. Security

Manifest encryption follows draft Section 3.8.1: AES-GCM with a per-manifest
SecurityCtx (KeyNum, 12-byte random nonce, AeadMode), a KDF over the key
material with a "FLIC" fixed-info, and the Node TLV header as additional
authenticated data. In the NDN adaptation without an outer Manifest TLV,
the AAD is the SecurityCtx bytes followed by the Node TLV header. Each
manifest decrypts independently, so wrong keys fail authentication at the
first encrypted node. Data objects remain in clear; confidentiality
protects the tree structure and metadata. RSA-OAEP key transport is parsed
but not decrypted, and AES-CCM is not implemented; these are the main
security gaps.

## 8. Verification and interoperability

### 8.1 Invariant

The interoperability contract is byte-identity: for identical inputs and
options, all three builders must write identical object files, identical
`root.data`, and identical `store.json`. This is checked with `diff -r`
after every store build in the suite. It is a strong check because the wire
format includes the signature bytes; any divergence in TLV layout, integer
encoding, MetaInfo handling, digest coverage, or signer behavior changes
the bytes.

### 8.2 Reference collection

The main fixture is a 1 MiB pseudo-random input (seed 42), 4096-byte chunks,
32 data pointers per leaf, 8 manifest pointers per interior node, prefixes
`/test/data` and `/test/mfst`, and two locators. It yields 256 data objects
and 9 manifests plus the root: 266 object files total. The root is
`/test/mfst/seg=9`, root implicit digest
`d5c33c75981f8860676e03a346ecd393fd2f88f89840ed2d80bd4f916683381b`, root
subtree digest
`3ae577f51f02990716912139fa92c2aa8ad8d492eda34007b429e456ea719975`.
All three implementations produce stores that are byte-identical, including
this fixture.

### 8.3 The interop suite (`make interop`)

Current output, abbreviated:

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

### 8.4 The parameter matrix (`make matrix`)

`interop/matrix.py` sweeps build configurations and compares every store
file across C++ and Go, with cross-fetches both ways for each case:

* empty input, 1 byte, chunk=1, deep chains, prefix naming, no
  sizes/digests, 64 KiB chunks, and the 1 MiB collection;
* encrypted segmented and prefix collections, cross-decrypted in both
  directions, with wrong-key rejection by both consumers;
* corrupted data objects, corrupted manifests, and truncated objects, all
  rejected by both consumers;
* manifest fan-out 1, rejected by both builders with an explicit error.

### 8.5 Unit tests

* C++: `flic-unit` under CTest (codec round trips, builder/consumer round
  trips, digest-mismatch rejection).
* Go: 6 tests including encryption round trip, wrong-key rejection, and
  digest-mismatch injection.
* Clojure: 9 tests, 28 assertions, covering codec round trips, build and
  fetch, prefix naming, empty input, no-metadata mode, encryption with
  wrong-key rejection, tamper rejection, and Interest packet encode/parse.

## 9. Results

| Property | Result |
| --- | --- |
| Wire compatibility | Byte-identical stores across C++, Go, Clojure |
| Cross-language fetch | All six directions pass locally and over NDN |
| Manifest encryption | AES-128/256-GCM, cross-decrypt both ways |
| Tamper rejection | Corrupt data, corrupt manifests, truncation all rejected |
| Reference collection | 1 MiB, 256 data + 9 manifests, root digest reproducible |
| Live network | Serve and fetch through ndnd v1.5.3 in all combinations |

## 10. Limitations and future work

* RSA-OAEP key transport and AES-CCM remain to be implemented; the wire
  parsing for both is in place.
* A seek API over the recorded sizes would enable random access without a
  wire change.
* Root signature validation is a caller policy in all three
  implementations; a packaged validator (ndn-cxx Validator, ndnd trust
  schema, icn-clj chain verifier) would make this turnkey.
* The interop fixtures use digest-signed roots for reproducibility;
  publisher-key roots are supported but not yet part of the suite.
* Forwarding hints are emitted only by the C++ consumer; the Go and Clojure
  consumers ignore locators for now.

## 11. References

* C. Tschudin, C. A. Wood, M. Mosko, D. Oran, "File-Like ICN Collections
  (FLIC)", draft-irtf-icnrg-flic-07, March 2025.
* Named Data Networking: ndn-cxx 0.9.0 (<https://github.com/named-data/ndn-cxx>).
* NDNd v1.5.3 (<https://github.com/named-data/ndnd>).
* icn-clj, NDN for Clojure (<https://github.com/dku/icn-clj>).
* NDN Packet Format Specification v0.3.
* Earlier FLIC implementations and drafts: mmosko/ccnpy, the CCNx FLIC
  prototype, and the FLIC updates presented at ICNRG meetings.
