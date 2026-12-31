package flic

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"

	enc "github.com/named-data/ndnd/std/encoding"
	"github.com/named-data/ndnd/std/ndn"
)

func mustName(t *testing.T, s string) enc.Name {
	t.Helper()
	n, err := enc.NameFromStr(s)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func testData(size int) []byte {
	data := make([]byte, size)
	state := uint32(0x12345678)
	for i := range data {
		state = state*1664525 + 1013904223
		data[i] = byte(state >> 24)
	}
	return data
}

func TestCodecRoundTrip(t *testing.T) {
	d := Digest{}
	for i := range d {
		d[i] = 0xCD
	}
	h := Digest{}
	for i := range h {
		h[i] = 0x01
	}
	manifest := Manifest{}
	manifest.Node.Data.SubtreeSize = u64(1234)
	manifest.Node.Data.SubtreeDigest = &d
	manifest.Node.Data.Locators = []enc.Name{mustName(t, "/hint/one")}

	manifest.Node.Data.NcDefs = []NameConstructor{{
		NcID:       7,
		Schema:     SchemaSegmented,
		Prefix:     mustName(t, "/test/prefix"),
		SuffixType: 0x32,
		Locators:   []enc.Name{mustName(t, "/hint/two")},
	}}

	group := HashGroup{}
	group.Data.NcID = u64(7)
	group.Data.StartSegmentID = u64(42)
	group.Data.LeafSize = u64(100)
	group.Data.LeafDigest = &d
	group.Pointers = []Pointer{{
		Hash:      h,
		Size:      u64(100),
		SegmentID: u64(42),
		Link:      mustName(t, "/test/link"),
	}}
	manifest.Node.Groups = []HashGroup{group}

	encoded, err := EncodeManifest(&manifest)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeManifest(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if decoded.Node.Data.SubtreeSize == nil || *decoded.Node.Data.SubtreeSize != 1234 {
		t.Fatal("subtree size mismatch")
	}
	if len(decoded.Node.Data.NcDefs) != 1 || decoded.Node.Data.NcDefs[0].Schema != SchemaSegmented {
		t.Fatal("ncdef mismatch")
	}
	if len(decoded.Node.Groups) != 1 || len(decoded.Node.Groups[0].Pointers) != 1 {
		t.Fatal("group mismatch")
	}
	ptr := decoded.Node.Groups[0].Pointers[0]
	if ptr.Size == nil || *ptr.Size != 100 || ptr.SegmentID == nil || *ptr.SegmentID != 42 {
		t.Fatal("pointer annotations mismatch")
	}
	if ptr.Link.String() != "/test/link" || ptr.Hash != h {
		t.Fatal("pointer mismatch")
	}
}

func TestBuildFetch(t *testing.T) {
	input := testData(100_000)
	opts := BuildOptions{
		Naming:                  NamingSegmented,
		ChunkSize:               1000,
		DataPtrsPerManifest:     8,
		ManifestPtrsPerManifest: 4,
		DataPrefix:              mustName(t, "/test/data"),
		ManifestPrefix:          mustName(t, "/test/mfst"),
		Locators:                []enc.Name{mustName(t, "/locator/a"), mustName(t, "/locator/b")},
		IncludeSizes:            true,
		IncludeDigests:          true,
	}
	coll, err := Build(input, opts, nil)
	if err != nil {
		t.Fatal(err)
	}
	if coll.DataCount != 100 {
		t.Fatalf("data count = %d", coll.DataCount)
	}
	if coll.ManifestCount <= 1 {
		t.Fatalf("manifest count = %d", coll.ManifestCount)
	}

	store := NewMemoryStore()
	for _, wire := range coll.Objects {
		if _, err := store.Add(wire); err != nil {
			t.Fatal(err)
		}
	}
	consumer := NewConsumer(store, DefaultFetchOptions())
	out, err := consumer.Fetch(coll.Root)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out, input) {
		t.Fatal("reconstructed data mismatch")
	}
	if consumer.Stats().Bytes != uint64(len(input)) {
		t.Fatalf("stats bytes = %d", consumer.Stats().Bytes)
	}
}

func TestPrefixNaming(t *testing.T) {
	input := testData(10_000)
	opts := BuildOptions{
		Naming:                  NamingPrefix,
		ChunkSize:               512,
		DataPtrsPerManifest:     4,
		ManifestPtrsPerManifest: 4,
		DataPrefix:              mustName(t, "/test/prefix/data"),
		ManifestPrefix:          mustName(t, "/test/prefix/mfst"),
		IncludeSizes:            true,
		IncludeDigests:          true,
	}
	coll, err := Build(input, opts, nil)
	if err != nil {
		t.Fatal(err)
	}
	store := NewMemoryStore()
	for _, wire := range coll.Objects {
		if _, err := store.Add(wire); err != nil {
			t.Fatal(err)
		}
	}
	out, err := NewConsumer(store, DefaultFetchOptions()).Fetch(coll.Root)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out, input) {
		t.Fatal("reconstructed data mismatch")
	}
}

func TestEncryption(t *testing.T) {
	input := testData(20_000)
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(0xA0 + i)
	}
	opts := BuildOptions{
		ChunkSize:               1000,
		DataPtrsPerManifest:     4,
		ManifestPtrsPerManifest: 4,
		DataPrefix:              mustName(t, "/enc/data"),
		ManifestPrefix:          mustName(t, "/enc/mfst"),
		IncludeSizes:            true,
		IncludeDigests:          true,
		Encryption:              &AeadOptions{KeyNum: 7, Key: key, Mode: AeadAES256GCM},
	}
	coll, err := Build(input, opts, nil)
	if err != nil {
		t.Fatal(err)
	}
	store := NewMemoryStore()
	for _, wire := range coll.Objects {
		if _, err := store.Add(wire); err != nil {
			t.Fatal(err)
		}
	}
	fetchOpts := DefaultFetchOptions()
	fetchOpts.AeadKeys = map[uint64][]byte{7: key}
	out, err := NewConsumer(store, fetchOpts).Fetch(coll.Root)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out, input) {
		t.Fatal("reconstructed data mismatch")
	}

	badOpts := DefaultFetchOptions()
	badOpts.AeadKeys = map[uint64][]byte{7: make([]byte, 32)}
	if _, err := NewConsumer(store, badOpts).Fetch(coll.Root); err == nil {
		t.Fatal("wrong key should fail")
	}
}

func TestDigestMismatch(t *testing.T) {
	input := testData(4000)
	opts := BuildOptions{
		ChunkSize:               500,
		DataPtrsPerManifest:     4,
		ManifestPtrsPerManifest: 2,
		DataPrefix:              mustName(t, "/tamper/data"),
		ManifestPrefix:          mustName(t, "/tamper/mfst"),
		IncludeSizes:            true,
		IncludeDigests:          true,
	}
	coll, err := Build(input, opts, nil)
	if err != nil {
		t.Fatal(err)
	}
	store := NewMemoryStore()
	for _, wire := range coll.Objects {
		if _, err := store.Add(wire); err != nil {
			t.Fatal(err)
		}
	}

	var target enc.Name
	var targetDigest Digest
	var tampered enc.Wire
	for _, wire := range coll.Objects {
		d, err := ParseData(wire)
		if err != nil {
			t.Fatal(err)
		}
		if IsManifest(d) {
			continue
		}
		targetDigest = ImplicitDigest(wire)
		target = d.Name().Append(enc.NewBytesComponent(enc.TypeImplicitSha256DigestComponent, targetDigest[:]))
		tampered, err = MakeData(d.Name(), []byte("tampered"), ndn.ContentTypeBlob, nil)
		if err != nil {
			t.Fatal(err)
		}
		break
	}
	if target == nil {
		t.Fatal("no data object found")
	}
	store.byName[string(target.Bytes())] = tampered
	store.byDigest[targetDigest] = tampered

	_, err = NewConsumer(store, DefaultFetchOptions()).Fetch(coll.Root)
	if err == nil || !strings.Contains(err.Error(), "digest mismatch") {
		t.Fatalf("expected digest mismatch, got %v", err)
	}
}

func TestRootDigest(t *testing.T) {
	input := testData(1024)
	opts := BuildOptions{
		ChunkSize:               256,
		DataPtrsPerManifest:     2,
		ManifestPtrsPerManifest: 2,
		DataPrefix:              mustName(t, "/t/d"),
		ManifestPrefix:          mustName(t, "/t/m"),
		IncludeSizes:            true,
		IncludeDigests:          true,
	}
	coll, err := Build(input, opts, nil)
	if err != nil {
		t.Fatal(err)
	}
	if coll.RootDigest != ImplicitDigest(coll.Root) {
		t.Fatal("root digest mismatch")
	}
	if got := hex.EncodeToString(coll.RootDigest[:]); len(got) != 64 {
		t.Fatal("bad digest hex")
	}
}
