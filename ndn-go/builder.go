package flic

import (
	"crypto/sha256"
	"fmt"

	enc "github.com/named-data/ndnd/std/encoding"
	"github.com/named-data/ndnd/std/ndn"
	"github.com/named-data/ndnd/std/security/signer"
)

// Naming selects the FLIC name constructor strategy.
type Naming int

const (
	NamingSegmented Naming = iota
	NamingPrefix
)

// AeadOptions configures manifest encryption.
type AeadOptions struct {
	KeyNum uint64
	Key    []byte
	Mode   AeadMode
}

// BuildOptions configures a FLIC collection.
type BuildOptions struct {
	Naming                  Naming
	ChunkSize               int
	DataPtrsPerManifest     int
	ManifestPtrsPerManifest int
	DataPrefix              enc.Name
	ManifestPrefix          enc.Name
	SegmentType             uint32
	Locators                []enc.Name
	IncludeSizes            bool
	IncludeDigests          bool
	Encryption              *AeadOptions
}

// Collection is a built FLIC object graph.
type Collection struct {
	Root          enc.Wire
	Objects       []enc.Wire
	RootName      enc.Name
	RootDigest    Digest
	DataSize      uint64
	ManifestCount int
	DataCount     int
}

type record struct {
	wire        enc.Wire
	digest      Digest
	startOffset uint64
	endOffset   uint64
	segID       uint64
}

func sha256Bytes(b []byte) Digest {
	return Digest(sha256.Sum256(b))
}

func makeManifestData(name enc.Name, node *Node, sig ndn.Signer, aead *AeadOptions) (enc.Wire, error) {
	var payload []byte
	var err error
	if aead != nil {
		nonce, nerr := RandomNonce()
		if nerr != nil {
			return nil, nerr
		}
		payload, err = EncodeEncryptedManifest(node, &AeadCtx{
			KeyNum: aead.KeyNum,
			Mode:   aead.Mode,
			Nonce:  nonce,
		}, aead.Key)
		if err != nil {
			return nil, err
		}
	} else {
		payload, err = EncodeManifest(&Manifest{Node: *node})
		if err != nil {
			return nil, err
		}
	}
	return MakeData(name, payload, ContentTypeFLIC, sig)
}

func manifestName(opts *BuildOptions, segID uint64) enc.Name {
	if opts.Naming == NamingSegmented {
		return appendSegment(opts.ManifestPrefix, opts.SegmentType, segID)
	}
	return opts.ManifestPrefix
}

func dataName(opts *BuildOptions, segID uint64) enc.Name {
	if opts.Naming == NamingSegmented {
		return appendSegment(opts.DataPrefix, opts.SegmentType, segID)
	}
	return opts.DataPrefix
}

// Build creates a FLIC collection for input, signed at the root by rootSigner.
func Build(input []byte, opts BuildOptions, rootSigner ndn.Signer) (*Collection, error) {
	if opts.ChunkSize <= 0 || opts.DataPtrsPerManifest <= 0 {
		return nil, fmt.Errorf("flic: invalid build options")
	}
	if opts.ManifestPtrsPerManifest < 2 {
		return nil, fmt.Errorf("flic: manifest pointers per manifest must be at least 2")
	}
	if opts.SegmentType == 0 {
		opts.SegmentType = 0x32
	}
	if opts.DataPrefix == nil || opts.ManifestPrefix == nil {
		return nil, fmt.Errorf("flic: data and manifest prefixes are required")
	}
	if rootSigner == nil {
		rootSigner = signer.NewSha256Signer()
	}
	digestSigner := signer.NewSha256Signer()

	const dataNcID = uint64(1)
	const manifestNcID = uint64(2)

	dataSize := uint64(len(input))
	chunkSize := uint64(opts.ChunkSize)
	chunkCount := (dataSize + chunkSize - 1) / chunkSize
	if chunkCount == 0 {
		chunkCount = 1
	}

	coll := &Collection{DataSize: dataSize}
	var dataRecords []record
	var err error

	for i := uint64(0); i < chunkCount; i++ {
		offset := i * chunkSize
		if offset > dataSize {
			offset = dataSize
		}
		length := chunkSize
		if length > dataSize-offset {
			length = dataSize - offset
		}
		wire, err := MakeData(dataName(&opts, i), input[offset:offset+length], ndn.ContentTypeBlob, digestSigner)
		if err != nil {
			return nil, err
		}
		dataRecords = append(dataRecords, record{
			wire:        wire,
			digest:      ImplicitDigest(wire),
			startOffset: offset,
			endOffset:   offset + length,
			segID:       i,
		})
		coll.Objects = append(coll.Objects, wire)
	}
	coll.DataCount = len(dataRecords)

	var current []record
	var nextManifestID uint64

	// Leaf manifests.
	for start := 0; start < len(dataRecords); start += opts.DataPtrsPerManifest {
		end := start + opts.DataPtrsPerManifest
		if end > len(dataRecords) {
			end = len(dataRecords)
		}

		group := HashGroup{}
		group.Data.NcID = u64(dataNcID)
		if opts.Naming == NamingSegmented {
			group.Data.StartSegmentID = u64(dataRecords[start].segID)
		}
		leafStart := dataRecords[start].startOffset
		leafEnd := dataRecords[end-1].endOffset
		if opts.IncludeSizes {
			group.Data.LeafSize = u64(leafEnd - leafStart)
		}
		if opts.IncludeDigests {
			d := sha256Bytes(input[leafStart:leafEnd])
			group.Data.LeafDigest = &d
		}
		for i := start; i < end; i++ {
			ptr := Pointer{Hash: dataRecords[i].digest}
			if opts.IncludeSizes {
				ptr.Size = u64(dataRecords[i].endOffset - dataRecords[i].startOffset)
			}
			group.Pointers = append(group.Pointers, ptr)
		}

		node := Node{}
		node.Data.SubtreeSize = u64(leafEnd - leafStart)
		if opts.IncludeDigests {
			d := sha256Bytes(input[leafStart:leafEnd])
			node.Data.SubtreeDigest = &d
		}
		node.Groups = append(node.Groups, group)

		segID := nextManifestID
		nextManifestID++
		wire, err := makeManifestData(manifestName(&opts, segID), &node, digestSigner, opts.Encryption)
		if err != nil {
			return nil, err
		}
		rec := record{
			wire:        wire,
			digest:      ImplicitDigest(wire),
			startOffset: leafStart,
			endOffset:   leafEnd,
			segID:       segID,
		}
		coll.Objects = append(coll.Objects, wire)
		current = append(current, rec)
		coll.ManifestCount++
	}

	// Interior manifests.
	for len(current) > 1 {
		var next []record
		for start := 0; start < len(current); start += opts.ManifestPtrsPerManifest {
			end := start + opts.ManifestPtrsPerManifest
			if end > len(current) {
				end = len(current)
			}

			group := HashGroup{}
			group.Data.NcID = u64(manifestNcID)
			if opts.Naming == NamingSegmented {
				group.Data.StartSegmentID = u64(current[start].segID)
			}
			startOffset := current[start].startOffset
			endOffset := current[end-1].endOffset
			if opts.IncludeSizes {
				group.Data.SubtreeSize = u64(endOffset - startOffset)
			}
			if opts.IncludeDigests {
				d := sha256Bytes(input[startOffset:endOffset])
				group.Data.SubtreeDigest = &d
			}
			for i := start; i < end; i++ {
				ptr := Pointer{Hash: current[i].digest}
				if opts.IncludeSizes {
					ptr.Size = u64(current[i].endOffset - current[i].startOffset)
				}
				group.Pointers = append(group.Pointers, ptr)
			}

			node := Node{}
			node.Data.SubtreeSize = u64(endOffset - startOffset)
			if opts.IncludeDigests {
				d := sha256Bytes(input[startOffset:endOffset])
				node.Data.SubtreeDigest = &d
			}
			node.Groups = append(node.Groups, group)

			segID := nextManifestID
			nextManifestID++
			wire, err := makeManifestData(manifestName(&opts, segID), &node, digestSigner, opts.Encryption)
			if err != nil {
				return nil, err
			}
			rec := record{
				wire:        wire,
				digest:      ImplicitDigest(wire),
				startOffset: startOffset,
				endOffset:   endOffset,
				segID:       segID,
			}
			coll.Objects = append(coll.Objects, wire)
			next = append(next, rec)
			coll.ManifestCount++
		}
		current = next
	}
	top := current[0]

	// Root manifest.
	root := Manifest{}
	root.Node.Data.SubtreeSize = u64(dataSize)
	if opts.IncludeDigests {
		d := sha256Bytes(input)
		root.Node.Data.SubtreeDigest = &d
	}
	if len(opts.Locators) > 0 {
		root.Node.Data.Locators = opts.Locators
	}

	dataNc := NameConstructor{NcID: dataNcID, Locators: opts.Locators}
	manifestNc := NameConstructor{NcID: manifestNcID, Locators: opts.Locators}
	if opts.Naming == NamingSegmented {
		dataNc.Schema = SchemaSegmented
		dataNc.Prefix = opts.DataPrefix
		dataNc.SuffixType = opts.SegmentType
		manifestNc.Schema = SchemaSegmented
		manifestNc.Prefix = opts.ManifestPrefix
		manifestNc.SuffixType = opts.SegmentType
	} else {
		dataNc.Schema = SchemaPrefix
		dataNc.Prefix = opts.DataPrefix
		manifestNc.Schema = SchemaPrefix
		manifestNc.Prefix = opts.ManifestPrefix
	}
	root.Node.Data.NcDefs = []NameConstructor{dataNc, manifestNc}

	rootGroup := HashGroup{}
	rootGroup.Data.NcID = u64(manifestNcID)
	if opts.Naming == NamingSegmented {
		rootGroup.Data.StartSegmentID = u64(top.segID)
	}
	if opts.IncludeSizes {
		rootGroup.Data.SubtreeSize = u64(top.endOffset - top.startOffset)
	}
	if opts.IncludeDigests {
		d := sha256Bytes(input[top.startOffset:top.endOffset])
		rootGroup.Data.SubtreeDigest = &d
	}
	topPtr := Pointer{Hash: top.digest}
	if opts.IncludeSizes {
		topPtr.Size = u64(top.endOffset - top.startOffset)
	}
	rootGroup.Pointers = []Pointer{topPtr}
	root.Node.Groups = []HashGroup{rootGroup}

	rootSegID := nextManifestID
	var rootName enc.Name
	if opts.Naming == NamingSegmented {
		rootName = appendSegment(opts.ManifestPrefix, opts.SegmentType, rootSegID)
	} else {
		rootName = opts.ManifestPrefix.Append(enc.NewGenericComponent("root"))
	}

	var rootPayload []byte
	if opts.Encryption != nil {
		nonce, nerr := RandomNonce()
		if nerr != nil {
			return nil, nerr
		}
		rootPayload, err = EncodeEncryptedManifest(&root.Node, &AeadCtx{
			KeyNum: opts.Encryption.KeyNum,
			Mode:   opts.Encryption.Mode,
			Nonce:  nonce,
		}, opts.Encryption.Key)
		if err != nil {
			return nil, err
		}
	} else {
		rootPayload, err = EncodeManifest(&root)
		if err != nil {
			return nil, err
		}
	}
	coll.Root, err = MakeData(rootName, rootPayload, ContentTypeFLIC, rootSigner)
	if err != nil {
		return nil, err
	}
	coll.RootName = rootName
	coll.RootDigest = ImplicitDigest(coll.Root)
	coll.Objects = append(coll.Objects, coll.Root)
	return coll, nil
}
