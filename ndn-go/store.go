package flic

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	enc "github.com/named-data/ndnd/std/encoding"
)

// MemoryStore is an in-memory FLIC object store.
type MemoryStore struct {
	byName   map[string]enc.Wire
	byDigest map[Digest]enc.Wire
}

// NewMemoryStore creates an empty store.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		byName:   make(map[string]enc.Wire),
		byDigest: make(map[Digest]enc.Wire),
	}
}

// Add stores a Data packet and returns its implicit digest.
func (s *MemoryStore) Add(wire enc.Wire) (Digest, error) {
	d, err := ParseData(wire)
	if err != nil {
		return Digest{}, err
	}
	digest := ImplicitDigest(wire)
	s.byDigest[digest] = wire
	s.byName[string(d.Name().Bytes())] = wire
	full := d.Name().Append(enc.NewBytesComponent(enc.TypeImplicitSha256DigestComponent, digest[:]))
	s.byName[string(full.Bytes())] = wire
	return digest, nil
}

// Fetch implements Fetcher.
func (s *MemoryStore) Fetch(name enc.Name) (enc.Wire, error) {
	if wire, ok := s.byName[string(name.Bytes())]; ok {
		return wire, nil
	}
	if len(name) > 0 && name[len(name)-1].Typ == enc.TypeImplicitSha256DigestComponent {
		var digest Digest
		copy(digest[:], name[len(name)-1].Val)
		if wire, ok := s.byDigest[digest]; ok {
			return wire, nil
		}
	}
	return nil, fmt.Errorf("flic: object not found: %s", name.String())
}

// StoreMeta is the on-disk store metadata.
type StoreMeta struct {
	Version        int      `json:"version"`
	Profile        string   `json:"profile"`
	RootName       string   `json:"rootName"`
	RootDigest     string   `json:"rootDigest"`
	DataSize       uint64   `json:"dataSize"`
	ChunkSize      int      `json:"chunkSize"`
	Naming         string   `json:"naming"`
	DataPrefix     string   `json:"dataPrefix"`
	ManifestPrefix string   `json:"manifestPrefix"`
	Locators       []string `json:"locators,omitempty"`
	DataCount      int      `json:"dataCount"`
	ManifestCount  int      `json:"manifestCount"`
	Encrypted      bool     `json:"encrypted,omitempty"`
	KeyNum         uint64   `json:"keyNum,omitempty"`
	AeadMode       uint64   `json:"aeadMode,omitempty"`
}

// SaveStore writes a collection to a directory.
func SaveStore(dir string, coll *Collection, opts BuildOptions) error {
	if err := os.MkdirAll(filepath.Join(dir, "objects"), 0o755); err != nil {
		return err
	}
	objects := make(map[string]bool)
	for _, wire := range coll.Objects {
		digest := ImplicitDigest(wire)
		name := hex.EncodeToString(digest[:]) + ".data"
		if objects[name] {
			continue
		}
		objects[name] = true
		if err := os.WriteFile(filepath.Join(dir, "objects", name), wire.Join(), 0o644); err != nil {
			return err
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "root.data"), coll.Root.Join(), 0o644); err != nil {
		return err
	}

	naming := "segmented"
	if opts.Naming == NamingPrefix {
		naming = "prefix"
	}
	locators := make([]string, 0, len(opts.Locators))
	for _, locator := range opts.Locators {
		locators = append(locators, locator.String())
	}
	meta := StoreMeta{
		Version:        1,
		Profile:        "ndn-flic/1",
		RootName:       coll.RootName.String(),
		RootDigest:     hex.EncodeToString(coll.RootDigest[:]),
		DataSize:       coll.DataSize,
		ChunkSize:      opts.ChunkSize,
		Naming:         naming,
		DataPrefix:     opts.DataPrefix.String(),
		ManifestPrefix: opts.ManifestPrefix.String(),
		Locators:       locators,
		DataCount:      coll.DataCount,
		ManifestCount:  coll.ManifestCount,
	}
	if opts.Encryption != nil {
		meta.Encrypted = true
		meta.KeyNum = opts.Encryption.KeyNum
		meta.AeadMode = uint64(opts.Encryption.Mode)
	}
	encoded, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "store.json"), encoded, 0o644)
}

// LoadStore reads a collection directory.
func LoadStore(dir string) (*MemoryStore, enc.Wire, *StoreMeta, error) {
	metaBytes, err := os.ReadFile(filepath.Join(dir, "store.json"))
	if err != nil {
		return nil, nil, nil, err
	}
	var meta StoreMeta
	if err := json.Unmarshal(metaBytes, &meta); err != nil {
		return nil, nil, nil, err
	}
	rootBytes, err := os.ReadFile(filepath.Join(dir, "root.data"))
	if err != nil {
		return nil, nil, nil, err
	}
	root := enc.Wire{rootBytes}

	store := NewMemoryStore()
	if _, err := store.Add(root); err != nil {
		return nil, nil, nil, err
	}
	entries, err := os.ReadDir(filepath.Join(dir, "objects"))
	if err != nil {
		return nil, nil, nil, err
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".data") {
			continue
		}
		bytes, err := os.ReadFile(filepath.Join(dir, "objects", entry.Name()))
		if err != nil {
			return nil, nil, nil, err
		}
		if _, err := store.Add(enc.Wire{bytes}); err != nil {
			return nil, nil, nil, err
		}
	}
	return store, root, &meta, nil
}
