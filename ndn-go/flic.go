package flic

import (
	enc "github.com/named-data/ndnd/std/encoding"
)

// Digest is a SHA-256 digest.
type Digest [32]byte

// Schema is a name constructor schema type.
type Schema uint8

const (
	SchemaHash Schema = iota
	SchemaPrefix
	SchemaSegmented
)

// NameConstructor is a FLIC NcDef.
type NameConstructor struct {
	NcID          uint64
	Schema        Schema
	Prefix        enc.Name
	SuffixType    uint32
	Locators      []enc.Name
	ProtocolFlags []byte
}

// Pointer is one manifest pointer and its optional annotations.
type Pointer struct {
	Hash      Digest
	SegmentID *uint64
	Size      *uint64
	Link      enc.Name
}

// GroupData is per-HashGroup metadata.
type GroupData struct {
	NcID           *uint64
	LeafSize       *uint64
	LeafDigest     *Digest
	SubtreeSize    *uint64
	SubtreeDigest  *Digest
	StartSegmentID *uint64
	Locators       []enc.Name
}

// HashGroup is a group of pointers.
type HashGroup struct {
	Data     GroupData
	Pointers []Pointer
}

// NodeData is node-wide metadata.
type NodeData struct {
	SubtreeSize   *uint64
	SubtreeDigest *Digest
	Locators      []enc.Name
	NcDefs        []NameConstructor
}

// Node is an unencrypted manifest node.
type Node struct {
	Data   NodeData
	Groups []HashGroup
	Pad    []byte
}

// AeadMode is an RFC 5116 AEAD algorithm.
type AeadMode uint64

const (
	AeadAES128GCM AeadMode = 1
	AeadAES256GCM AeadMode = 2
	AeadAES128CCM AeadMode = 3
	AeadAES256CCM AeadMode = 4
)

// KdfData is optional HKDF information.
type KdfData struct {
	Alg  uint64
	Info []byte
}

// AeadCtx is the FLIC AEADCtx.
type AeadCtx struct {
	KeyNum uint64
	Nonce  []byte
	Mode   AeadMode
	Kdf    *KdfData
}

// RsaOaepCtx is the FLIC RsaOaepCtx.
type RsaOaepCtx struct {
	Aead       AeadCtx
	KeyID      []byte
	KeyLink    enc.Name
	HashAlg    *uint64
	WrappedKey []byte
}

// SecurityCtx is one of the FLIC security contexts.
type SecurityCtx struct {
	Aead    *AeadCtx
	RsaOaep *RsaOaepCtx
}

// Manifest is a FLIC manifest payload.
type Manifest struct {
	SecurityCtx   *SecurityCtx
	Node          Node
	EncryptedNode []byte
	AuthTag       []byte
}

func u64(v uint64) *uint64 { return &v }

func digestPtr(d Digest) *Digest { return &d }
