# NDN-FLIC/1 wire profile

This implementation follows **draft-irtf-icnrg-flic-07** (Tschudin, Wood,
Mosko, Oran, March 2025) for NDN.  The draft registers CCNx TLV values
(context-relative, starting at 0x0000) but leaves the NDN TLV assignment
implicit: NDN TLV type 0 cannot be encoded, so an NDN profile needs its own
numbers.  `NDN-FLIC/1` is the stable profile used by all three implementations in
this repository.

## NDN packet shape

* A manifest is an NDN **Data** packet with `ContentType = 1024` (FLIC).
* Its Content is the manifest payload: `[SecurityCtx] (Node | EncryptedNode) [AuthTag]`.
* There is **no outer `T_FLIC_MANIFEST` TLV**: in NDN the Data packet and its
  ContentType play that role (draft Section 3.9.2).
* Application data objects use `ContentType = Blob` (0), usually omitted from
  MetaInfo because it is the NDN default.
* `HashValue` is an NDN `ImplicitSha256DigestComponent` (type 0x01, 32 bytes).
* A `Locator`/`Link` is a `Link` TLV (0x125) wrapping a standard NDN `Name`
  TLV (0x07).  `Locators` is a sequence of such Link TLVs.
* TLV framing is the NDN 1/3/5-octet type and length encoding.  FLIC
  `INTEGER` fields are minimal big-endian unsigned integers of 1-8 octets.

## TLV types

| Type | Name | Context |
|------|------|---------|
| 0x100 | SecurityCtx | Manifest payload |
| 0x101 | Node | Manifest payload |
| 0x102 | EncryptedNode | Manifest payload |
| 0x103 | AuthTag | Manifest payload |
| 0x104 | AeadCtx | SecurityCtx |
| 0x105 | RsaOaepCtx | SecurityCtx |
| 0x106 | KeyNum | AEAD / RSA-OAEP context |
| 0x107 | Nonce | AEAD / RSA-OAEP context |
| 0x108 | AeadMode | AEAD / RSA-OAEP context |
| 0x109 | KdfData | AEAD / RSA-OAEP context |
| 0x10A | KdfAlg | KdfData |
| 0x10B | KdfInfo | KdfData |
| 0x10C | HashAlg | RsaOaepCtx |
| 0x10D | WrappedKey | RsaOaepCtx |
| 0x10E | KeyId | RsaOaepCtx |
| 0x110 | NodeData | Node |
| 0x111 | HashGroup | Node |
| 0x112 | SubtreeSize | NodeData / GroupData |
| 0x113 | SubtreeDigest | NodeData / GroupData |
| 0x114 | NcDef | NodeData |
| 0x115 | NcId | NcDef / GroupData |
| 0x116 | Locators | NodeData / GroupData / NcDef |
| 0x117 | Ptrs | HashGroup |
| 0x118 | AnnotatedPtrs | HashGroup |
| 0x119 | PtrBlock | AnnotatedPtrs |
| 0x11A | Ptr | Ptrs / PtrBlock |
| 0x11B | GroupData | HashGroup |
| 0x11C | Pad | Node |
| 0x120 | HashSchema | NcSchema |
| 0x121 | PrefixSchema | NcSchema |
| 0x122 | SegmentedSchema | NcSchema |
| 0x123 | SuffixType | NcSchema |
| 0x124 | ProtocolFlags | NcSchema |
| 0x125 | Link | Locators / LinkAnnotation |
| 0x130 | LeafSize | GroupData |
| 0x131 | LeafDigest | GroupData |
| 0x132 | StartSegmentId | GroupData |
| 0x140 | SizeAnnotation | PtrBlock |
| 0x141 | SegmentIdAnnotation | PtrBlock |
| 0x142 | Vendor (T_ORG) | NodeData / GroupData / PtrBlock |

## Name constructors

The C++, Go, and Clojure consumers resolve an `NcId` against the definitions inherited
down the current branch.  `NcId 0` without a definition is the implicit
`HashSchema`.  The three schemas map to NDN as follows:

* **HashSchema**: Interest name is just the implicit digest component (empty
  name before it).  The locators become ForwardingHints.
* **PrefixSchema**: Interest name is the schema's Name followed by the
  implicit digest component.
* **SegmentedSchema**: Interest name is the schema's Name plus a component of
  type `SuffixType` (normally 0x32, an NDN Segment) whose value is the
  pointer's `SegmentIdAnnotation` or `StartSegmentId + pointer offset`,
  followed by the implicit digest component.

Locators are inherited in the order NcDef, GroupData, NodeData, and are used
as NDN ForwardingHints.  A testbed that does not route those hints must
disable them (`flic-get --ignore-hints` in C++).  The Go `EngineFetcher`
does not set ForwardingHints in the ndnd engine API path; names are resolved
through the forwarder FIB instead.

## Builder defaults

* Root manifest: signed, named, carries `SubtreeSize`, `SubtreeDigest`, the
  locators and the two `NcDef`s; it has exactly one HashGroup pointing at the
  top manifest.
* Below the root: a leaf-only tree.  Each leaf holds up to
  `dataPtrsPerManifest` direct pointers; each interior manifest holds up to
  `manifestPtrsPerManifest` indirect pointers.
* Data objects are numbered in traversal order (0..N-1); manifest segment IDs
  are assigned in creation order and are consecutive within every group.
* Pointers carry `SizeAnnotation` unless disabled; leaves carry `LeafSize`
  and `LeafDigest`; nodes and interior groups carry `SubtreeSize` and
  `SubtreeDigest`.  Digests are SHA-256 over the concatenated application
  payload bytes in traversal order.
* All non-root objects are signed with `DigestSha256`.  The root is signed by
  the caller's signer (default `DigestSha256` in the command-line tools).

## AEAD adaptation

The draft authenticates "the Manifest TLV through the end of the Node TLV
Length" as AAD.  NDN has no outer Manifest TLV, so **NDN-FLIC/1 uses the
SecurityCtx TLV bytes followed by the Node TLV header (type 0x101 and its
length)** as AAD.  Encryption is AES-128-GCM or AES-256-GCM with a 12-byte
nonce and a 16-byte tag; the tag is carried in `AuthTag`.  The Node body is
replaced in place by the ciphertext and the TLV type changes from `Node` to
`EncryptedNode`.

This implementation supports AES-GCM encryption and decryption.  AES-CCM and
RSA-OAEP key transport are parsed but not implemented; decrypting them
reports an error.

## Known deviations and open items

* `BlockHashGroup` is mentioned in Appendix A of the draft but does not
  appear in the grammar; it is not implemented.
* The builder produces leaf-only trees.  `manifestPtrsPerManifest` must be at
  least 2 (with 1 the tree cannot converge); chain structures with many direct
  pointers and one indirect pointer are not generated yet.
* Seeking is not exposed as an API, although `SizeAnnotation`, `LeafSize`,
  and `SubtreeSize` are recorded so the Appendix A seek algorithms can be
  added without a wire change.
* The draft's example implementations are CCNx-oriented; cross-checking with
  `ccnpy` requires the CCNx framing, which this NDN profile does not emit.
* The builder requires non-empty NDN names (NDNd's `MakeData` rejects an
  empty Name), so HashSchema is supported by the codec and consumer but not
  produced by the builder.
