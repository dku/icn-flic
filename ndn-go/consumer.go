package flic

import (
	"crypto/sha256"
	"fmt"

	enc "github.com/named-data/ndnd/std/encoding"
)

// Fetcher retrieves a Data packet by its full name (including implicit digest).
type Fetcher interface {
	Fetch(name enc.Name) (enc.Wire, error)
}

// FetchOptions configures collection retrieval.
type FetchOptions struct {
	VerifyImplicitDigest bool
	VerifyDigests        bool
	VerifySizes          bool
	MaxObjects           int
	MaxDepth             int
	AeadKeys             map[uint64][]byte
	ValidateRoot         func(enc.Wire) error
}

// DefaultFetchOptions returns verification enabled with generous limits.
func DefaultFetchOptions() FetchOptions {
	return FetchOptions{
		VerifyImplicitDigest: true,
		VerifyDigests:        true,
		VerifySizes:          true,
		MaxObjects:           1_000_000,
		MaxDepth:             128,
	}
}

// FetchStats reports retrieval work.
type FetchStats struct {
	Objects   int
	Manifests int
	Bytes     uint64
}

// Consumer traverses a FLIC manifest graph.
type Consumer struct {
	fetcher      Fetcher
	options      FetchOptions
	stats        FetchStats
	objectCache  map[Digest]enc.Wire
	subtreeCache map[Digest][]byte
}

// NewConsumer creates a consumer.
func NewConsumer(fetcher Fetcher, options FetchOptions) *Consumer {
	if options.MaxObjects <= 0 {
		options.MaxObjects = 1_000_000
	}
	if options.MaxDepth <= 0 {
		options.MaxDepth = 128
	}
	return &Consumer{
		fetcher:      fetcher,
		options:      options,
		objectCache:  make(map[Digest]enc.Wire),
		subtreeCache: make(map[Digest][]byte),
	}
}

// Stats returns the retrieval statistics.
func (c *Consumer) Stats() FetchStats { return c.stats }

// Fetch reconstructs the collection rooted at rootWire.
func (c *Consumer) Fetch(rootWire enc.Wire) ([]byte, error) {
	rootData, err := ParseData(rootWire)
	if err != nil {
		return nil, err
	}
	if !IsManifest(rootData) {
		return nil, fmt.Errorf("flic: root does not have ContentType 1024")
	}
	if c.options.ValidateRoot != nil {
		if err := c.options.ValidateRoot(rootWire); err != nil {
			return nil, err
		}
	}
	var out []byte
	if err := c.processManifest(rootWire, map[uint64]NameConstructor{}, &out, 0); err != nil {
		return nil, err
	}
	c.stats.Bytes = uint64(len(out))
	return out, nil
}

func (c *Consumer) processManifest(wire enc.Wire, inherited map[uint64]NameConstructor,
	out *[]byte, depth int) error {
	if depth > c.options.MaxDepth {
		return fmt.Errorf("flic: manifest tree is too deep")
	}
	data, err := ParseData(wire)
	if err != nil {
		return err
	}
	manifest, err := DecodeManifest(Content(data))
	if err != nil {
		return err
	}
	if manifest.SecurityCtx != nil && len(manifest.EncryptedNode) > 0 {
		ctx := manifest.SecurityCtx.Aead
		if ctx == nil {
			return fmt.Errorf("flic: RSA-OAEP manifests are not supported")
		}
		key, ok := c.options.AeadKeys[ctx.KeyNum]
		if !ok {
			return fmt.Errorf("flic: no key for KeyNum %d", ctx.KeyNum)
		}
		manifest, err = DecodeEncryptedManifest(Content(data), key)
		if err != nil {
			return err
		}
	}
	for _, nc := range manifest.Node.Data.NcDefs {
		inherited[nc.NcID] = nc
	}

	node := &manifest.Node
	nodeBegin := len(*out)

	for gi := range node.Groups {
		group := &node.Groups[gi]
		groupBegin := len(*out)

		ncID := uint64(0)
		if group.Data.NcID != nil {
			ncID = *group.Data.NcID
		}
		nc, ok := inherited[ncID]
		if !ok {
			if ncID != 0 {
				return fmt.Errorf("flic: unknown Name Constructor ID %d", ncID)
			}
			nc = NameConstructor{NcID: 0, Schema: SchemaHash}
		}

		for pi := range group.Pointers {
			ptr := &group.Pointers[pi]

			if sub, ok := c.subtreeCache[ptr.Hash]; ok {
				if c.options.VerifySizes && ptr.Size != nil && uint64(len(sub)) != *ptr.Size {
					return fmt.Errorf("flic: subtree size mismatch")
				}
				*out = append(*out, sub...)
				continue
			}

			child, ok := c.objectCache[ptr.Hash]
			if !ok {
				name, err := interestName(&nc, ptr, group, &node.Data, pi)
				if err != nil {
					return err
				}
				child, err = c.fetcher.Fetch(name)
				if err != nil {
					return err
				}
				c.stats.Objects++
				if c.stats.Objects > c.options.MaxObjects {
					return fmt.Errorf("flic: object limit exceeded")
				}
				if c.options.VerifyImplicitDigest && ImplicitDigest(child) != ptr.Hash {
					return fmt.Errorf("flic: implicit digest mismatch")
				}
				c.objectCache[ptr.Hash] = child
			}

			childData, err := ParseData(child)
			if err != nil {
				return err
			}
			if IsManifest(childData) {
				c.stats.Manifests++
				var sub []byte
				if err := c.processManifest(child, inherited, &sub, depth+1); err != nil {
					return err
				}
				if c.options.VerifySizes && ptr.Size != nil && uint64(len(sub)) != *ptr.Size {
					return fmt.Errorf("flic: subtree size mismatch")
				}
				*out = append(*out, sub...)
				c.subtreeCache[ptr.Hash] = sub
			} else {
				content := Content(childData)
				if c.options.VerifySizes && ptr.Size != nil && uint64(len(content)) != *ptr.Size {
					return fmt.Errorf("flic: data size mismatch")
				}
				*out = append(*out, content...)
			}
		}

		if c.options.VerifyDigests && group.Data.LeafDigest != nil {
			sum := sha256.Sum256((*out)[groupBegin:])
			if Digest(sum) != *group.Data.LeafDigest {
				return fmt.Errorf("flic: LeafDigest mismatch")
			}
		}
		if c.options.VerifyDigests && group.Data.SubtreeDigest != nil {
			sum := sha256.Sum256((*out)[groupBegin:])
			if Digest(sum) != *group.Data.SubtreeDigest {
				return fmt.Errorf("flic: Group SubtreeDigest mismatch")
			}
		}
	}

	if c.options.VerifyDigests && node.Data.SubtreeDigest != nil {
		sum := sha256.Sum256((*out)[nodeBegin:])
		if Digest(sum) != *node.Data.SubtreeDigest {
			return fmt.Errorf("flic: Node SubtreeDigest mismatch")
		}
	}
	return nil
}

func interestName(nc *NameConstructor, ptr *Pointer, group *HashGroup, nodeData *NodeData, offset int) (enc.Name, error) {
	var name enc.Name
	if ptr.Link != nil {
		name = ptr.Link
	} else {
		switch nc.Schema {
		case SchemaHash:
		case SchemaPrefix:
			name = nc.Prefix
		case SchemaSegmented:
			var seg uint64
			switch {
			case ptr.SegmentID != nil:
				seg = *ptr.SegmentID
			case group.Data.StartSegmentID != nil:
				seg = *group.Data.StartSegmentID + uint64(offset)
			default:
				return nil, fmt.Errorf("flic: segmented pointer without segment ID")
			}
			name = appendSegment(nc.Prefix, nc.SuffixType, seg)
		default:
			return nil, fmt.Errorf("flic: unknown schema")
		}
	}
	return name.Append(enc.NewBytesComponent(enc.TypeImplicitSha256DigestComponent, ptr.Hash[:])), nil
}
