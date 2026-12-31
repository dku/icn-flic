package flic

import (
	"fmt"

	enc "github.com/named-data/ndnd/std/encoding"
)

// NDN-FLIC/1 TLV type assignments.  See PROFILE.md.
const (
	tSecurityCtx   = 0x100
	tNode          = 0x101
	tEncryptedNode = 0x102
	tAuthTag       = 0x103

	tAeadCtx    = 0x104
	tRsaOaepCtx = 0x105
	tKeyNum     = 0x106
	tNonce      = 0x107
	tAeadMode   = 0x108
	tKdfData    = 0x109
	tKdfAlg     = 0x10A
	tKdfInfo    = 0x10B
	tHashAlg    = 0x10C
	tWrappedKey = 0x10D
	tKeyID      = 0x10E

	tNodeData      = 0x110
	tHashGroup     = 0x111
	tSubtreeSize   = 0x112
	tSubtreeDigest = 0x113
	tNcDef         = 0x114
	tNcID          = 0x115
	tLocators      = 0x116
	tPtrs          = 0x117
	tAnnotatedPtrs = 0x118
	tPtrBlock      = 0x119
	tPtr           = 0x11A
	tGroupData     = 0x11B
	tPad           = 0x11C

	tHashSchema      = 0x120
	tPrefixSchema    = 0x121
	tSegmentedSchema = 0x122
	tSuffixType      = 0x123
	tProtocolFlags   = 0x124
	tLink            = 0x125

	tLeafSize       = 0x130
	tLeafDigest     = 0x131
	tStartSegmentID = 0x132

	tSizeAnnotation      = 0x140
	tSegmentIDAnnotation = 0x141
	tVendor              = 0x142

	tHashValue = 0x01
	tName      = 0x07
)

// EncodeManifest encodes a plaintext manifest payload.
func EncodeManifest(m *Manifest) ([]byte, error) {
	if m == nil {
		return nil, fmt.Errorf("flic: nil manifest")
	}
	if m.SecurityCtx != nil || m.EncryptedNode != nil || m.AuthTag != nil {
		return nil, fmt.Errorf("flic: EncodeManifest only supports plaintext manifests")
	}
	return EncodeNode(&m.Node)
}

// DecodeManifest decodes a plaintext manifest payload.
func DecodeManifest(payload []byte) (*Manifest, error) {
	m := &Manifest{}
	r := &tlvReader{buf: payload}
	hasNode := false
	hasEncrypted := false
	for !r.eof() {
		elem, err := r.next()
		if err != nil {
			return nil, err
		}
		switch elem.typ {
		case tSecurityCtx:
			ctx, err := decodeSecurityCtx(elem.value)
			if err != nil {
				return nil, err
			}
			m.SecurityCtx = ctx
		case tNode:
			node, err := DecodeNode(elem.value)
			if err != nil {
				return nil, err
			}
			m.Node = *node
			hasNode = true
		case tEncryptedNode:
			m.EncryptedNode = append([]byte(nil), elem.value...)
			hasEncrypted = true
		case tAuthTag:
			m.AuthTag = append([]byte(nil), elem.value...)
		}
	}
	if hasNode == hasEncrypted {
		return nil, fmt.Errorf("flic: manifest must contain exactly one Node or EncryptedNode")
	}
	return m, nil
}

// EncodeNode encodes a Node TLV.
func EncodeNode(node *Node) ([]byte, error) {
	body, err := encodeNodeBody(node)
	if err != nil {
		return nil, err
	}
	out := &tlvWriter{}
	out.tlv(tNode, body)
	return out.buf, nil
}

func encodeNodeBody(node *Node) ([]byte, error) {
	if node == nil {
		return nil, fmt.Errorf("flic: nil node")
	}
	body := &tlvWriter{}
	nd, err := encodeNodeData(&node.Data)
	if err != nil {
		return nil, err
	}
	if len(nd) > 0 {
		body.tlv(tNodeData, nd)
	}
	for i := range node.Groups {
		group, err := encodeHashGroup(&node.Groups[i])
		if err != nil {
			return nil, err
		}
		body.raw(group)
	}
	if len(node.Pad) > 0 {
		body.tlv(tPad, node.Pad)
	}
	return body.buf, nil
}

// DecodeNode decodes a Node TLV.
func DecodeNode(payload []byte) (*Node, error) {
	node := &Node{}
	r := &tlvReader{buf: payload}
	hasGroups := false
	for !r.eof() {
		elem, err := r.next()
		if err != nil {
			return nil, err
		}
		switch elem.typ {
		case tNodeData:
			nd, err := decodeNodeData(elem.value)
			if err != nil {
				return nil, err
			}
			node.Data = *nd
		case tHashGroup:
			group, err := decodeHashGroup(elem.value)
			if err != nil {
				return nil, err
			}
			node.Groups = append(node.Groups, *group)
			hasGroups = true
		case tPad:
			node.Pad = append([]byte(nil), elem.value...)
		}
	}
	if !hasGroups {
		return nil, fmt.Errorf("flic: Node without HashGroups")
	}
	return node, nil
}

func encodeNodeData(data *NodeData) ([]byte, error) {
	w := &tlvWriter{}
	if data.SubtreeSize != nil {
		w.integer(tSubtreeSize, *data.SubtreeSize)
	}
	if data.SubtreeDigest != nil {
		w.tlv(tSubtreeDigest, data.SubtreeDigest[:])
	}
	if len(data.Locators) > 0 {
		encodeLocators(w, data.Locators)
	}
	for i := range data.NcDefs {
		nc, err := encodeNcDef(&data.NcDefs[i])
		if err != nil {
			return nil, err
		}
		w.raw(nc)
	}
	return w.buf, nil
}

func decodeNodeData(value []byte) (*NodeData, error) {
	data := &NodeData{}
	r := &tlvReader{buf: value}
	for !r.eof() {
		elem, err := r.next()
		if err != nil {
			return nil, err
		}
		switch elem.typ {
		case tSubtreeSize:
			v, err := decodeInteger(elem.value)
			if err != nil {
				return nil, err
			}
			data.SubtreeSize = &v
		case tSubtreeDigest:
			d, err := digestFromBytes(elem.value)
			if err != nil {
				return nil, err
			}
			data.SubtreeDigest = &d
		case tLocators:
			locs, err := decodeLocators(elem.value)
			if err != nil {
				return nil, err
			}
			data.Locators = locs
		case tNcDef:
			nc, err := decodeNcDef(elem.value)
			if err != nil {
				return nil, err
			}
			data.NcDefs = append(data.NcDefs, *nc)
		}
	}
	return data, nil
}

func encodeNcDef(nc *NameConstructor) ([]byte, error) {
	def := &tlvWriter{}
	def.integer(tNcID, nc.NcID)

	schema := &tlvWriter{}
	switch nc.Schema {
	case SchemaHash:
		if len(nc.Locators) > 0 {
			encodeLocators(schema, nc.Locators)
		}
		if len(nc.ProtocolFlags) > 0 {
			schema.tlv(tProtocolFlags, nc.ProtocolFlags)
		}
		def.tlv(tHashSchema, schema.buf)
	case SchemaPrefix:
		if nc.Prefix != nil {
			schema.raw(nc.Prefix.Bytes())
		}
		if len(nc.Locators) > 0 {
			encodeLocators(schema, nc.Locators)
		}
		if len(nc.ProtocolFlags) > 0 {
			schema.tlv(tProtocolFlags, nc.ProtocolFlags)
		}
		def.tlv(tPrefixSchema, schema.buf)
	case SchemaSegmented:
		if nc.Prefix != nil {
			schema.raw(nc.Prefix.Bytes())
		}
		schema.integer(tSuffixType, uint64(nc.SuffixType))
		if len(nc.Locators) > 0 {
			encodeLocators(schema, nc.Locators)
		}
		if len(nc.ProtocolFlags) > 0 {
			schema.tlv(tProtocolFlags, nc.ProtocolFlags)
		}
		def.tlv(tSegmentedSchema, schema.buf)
	default:
		return nil, fmt.Errorf("flic: unknown schema %d", nc.Schema)
	}

	out := &tlvWriter{}
	out.tlv(tNcDef, def.buf)
	return out.buf, nil
}

func decodeNcDef(value []byte) (*NameConstructor, error) {
	nc := &NameConstructor{}
	hasID := false
	hasSchema := false
	r := &tlvReader{buf: value}
	for !r.eof() {
		elem, err := r.next()
		if err != nil {
			return nil, err
		}
		switch elem.typ {
		case tNcID:
			v, err := decodeInteger(elem.value)
			if err != nil {
				return nil, err
			}
			nc.NcID = v
			hasID = true
		case tHashSchema, tPrefixSchema, tSegmentedSchema:
			hasSchema = true
			switch elem.typ {
			case tHashSchema:
				nc.Schema = SchemaHash
			case tPrefixSchema:
				nc.Schema = SchemaPrefix
			default:
				nc.Schema = SchemaSegmented
			}
			sr := &tlvReader{buf: elem.value}
			for !sr.eof() {
				f, err := sr.next()
				if err != nil {
					return nil, err
				}
				switch f.typ {
				case tName:
					name, err := enc.NameFromBytes(f.raw)
					if err != nil {
						return nil, err
					}
					nc.Prefix = name
				case tSuffixType:
					v, err := decodeInteger(f.value)
					if err != nil {
						return nil, err
					}
					nc.SuffixType = uint32(v)
				case tLocators:
					locs, err := decodeLocators(f.value)
					if err != nil {
						return nil, err
					}
					nc.Locators = locs
				case tProtocolFlags:
					nc.ProtocolFlags = append([]byte(nil), f.value...)
				}
			}
		}
	}
	if !hasID || !hasSchema {
		return nil, fmt.Errorf("flic: incomplete NcDef")
	}
	if nc.Schema == SchemaSegmented && nc.SuffixType == 0 {
		return nil, fmt.Errorf("flic: segmented NcDef without suffix type")
	}
	return nc, nil
}

func encodeLocators(w *tlvWriter, locators []enc.Name) {
	inner := &tlvWriter{}
	for _, locator := range locators {
		inner.tlv(tLink, locator.Bytes())
	}
	w.tlv(tLocators, inner.buf)
}

func decodeLocators(value []byte) ([]enc.Name, error) {
	var locators []enc.Name
	r := &tlvReader{buf: value}
	for !r.eof() {
		elem, err := r.next()
		if err != nil {
			return nil, err
		}
		switch elem.typ {
		case tLink:
			inner := &tlvReader{buf: elem.value}
			if inner.eof() {
				return nil, fmt.Errorf("flic: empty locator")
			}
			nameElem, err := inner.next()
			if err != nil {
				return nil, err
			}
			if nameElem.typ != tName {
				return nil, fmt.Errorf("flic: locator is not a Name")
			}
			name, err := enc.NameFromBytes(nameElem.raw)
			if err != nil {
				return nil, err
			}
			locators = append(locators, name)
		case tName:
			name, err := enc.NameFromBytes(elem.raw)
			if err != nil {
				return nil, err
			}
			locators = append(locators, name)
		}
	}
	return locators, nil
}

func encodeHashGroup(group *HashGroup) ([]byte, error) {
	body := &tlvWriter{}

	gd := &tlvWriter{}
	encodeGroupData(gd, &group.Data)
	if len(gd.buf) > 0 {
		body.tlv(tGroupData, gd.buf)
	}

	annotated := false
	for _, ptr := range group.Pointers {
		if ptr.SegmentID != nil || ptr.Size != nil || ptr.Link != nil {
			annotated = true
			break
		}
	}

	if !annotated {
		ptrs := &tlvWriter{}
		for _, ptr := range group.Pointers {
			hash := &tlvWriter{}
			hash.tlv(tHashValue, ptr.Hash[:])
			ptrs.tlv(tPtr, hash.buf)
		}
		body.tlv(tPtrs, ptrs.buf)
	} else {
		blocks := &tlvWriter{}
		for _, ptr := range group.Pointers {
			block := &tlvWriter{}
			if ptr.Size != nil {
				block.integer(tSizeAnnotation, *ptr.Size)
			}
			if ptr.SegmentID != nil {
				block.integer(tSegmentIDAnnotation, *ptr.SegmentID)
			}
			if ptr.Link != nil {
				block.tlv(tLink, ptr.Link.Bytes())
			}
			hash := &tlvWriter{}
			hash.tlv(tHashValue, ptr.Hash[:])
			block.tlv(tPtr, hash.buf)
			blocks.tlv(tPtrBlock, block.buf)
		}
		body.tlv(tAnnotatedPtrs, blocks.buf)
	}

	out := &tlvWriter{}
	out.tlv(tHashGroup, body.buf)
	return out.buf, nil
}

func encodeGroupData(w *tlvWriter, data *GroupData) {
	if data.NcID != nil {
		w.integer(tNcID, *data.NcID)
	}
	if data.LeafSize != nil {
		w.integer(tLeafSize, *data.LeafSize)
	}
	if data.LeafDigest != nil {
		w.tlv(tLeafDigest, data.LeafDigest[:])
	}
	if data.SubtreeSize != nil {
		w.integer(tSubtreeSize, *data.SubtreeSize)
	}
	if data.SubtreeDigest != nil {
		w.tlv(tSubtreeDigest, data.SubtreeDigest[:])
	}
	if data.StartSegmentID != nil {
		w.integer(tStartSegmentID, *data.StartSegmentID)
	}
	if len(data.Locators) > 0 {
		encodeLocators(w, data.Locators)
	}
}

func decodeGroupData(value []byte) (*GroupData, error) {
	data := &GroupData{}
	r := &tlvReader{buf: value}
	for !r.eof() {
		elem, err := r.next()
		if err != nil {
			return nil, err
		}
		switch elem.typ {
		case tNcID:
			v, err := decodeInteger(elem.value)
			if err != nil {
				return nil, err
			}
			data.NcID = &v
		case tLeafSize:
			v, err := decodeInteger(elem.value)
			if err != nil {
				return nil, err
			}
			data.LeafSize = &v
		case tLeafDigest:
			d, err := digestFromBytes(elem.value)
			if err != nil {
				return nil, err
			}
			data.LeafDigest = &d
		case tSubtreeSize:
			v, err := decodeInteger(elem.value)
			if err != nil {
				return nil, err
			}
			data.SubtreeSize = &v
		case tSubtreeDigest:
			d, err := digestFromBytes(elem.value)
			if err != nil {
				return nil, err
			}
			data.SubtreeDigest = &d
		case tStartSegmentID:
			v, err := decodeInteger(elem.value)
			if err != nil {
				return nil, err
			}
			data.StartSegmentID = &v
		case tLocators:
			locs, err := decodeLocators(elem.value)
			if err != nil {
				return nil, err
			}
			data.Locators = locs
		}
	}
	return data, nil
}

func decodeHashGroup(value []byte) (*HashGroup, error) {
	group := &HashGroup{}
	hasPointers := false
	r := &tlvReader{buf: value}
	for !r.eof() {
		elem, err := r.next()
		if err != nil {
			return nil, err
		}
		switch elem.typ {
		case tGroupData:
			gd, err := decodeGroupData(elem.value)
			if err != nil {
				return nil, err
			}
			group.Data = *gd
		case tPtrs:
			hasPointers = true
			pr := &tlvReader{buf: elem.value}
			for !pr.eof() {
				pe, err := pr.next()
				if err != nil {
					return nil, err
				}
				if pe.typ != tPtr {
					continue
				}
				hr := &tlvReader{buf: pe.value}
				if hr.eof() {
					return nil, fmt.Errorf("flic: empty pointer")
				}
				he, err := hr.next()
				if err != nil {
					return nil, err
				}
				if he.typ != tHashValue {
					return nil, fmt.Errorf("flic: pointer is not a hash value")
				}
				d, err := digestFromBytes(he.value)
				if err != nil {
					return nil, err
				}
				group.Pointers = append(group.Pointers, Pointer{Hash: d})
			}
		case tAnnotatedPtrs:
			hasPointers = true
			ar := &tlvReader{buf: elem.value}
			for !ar.eof() {
				be, err := ar.next()
				if err != nil {
					return nil, err
				}
				if be.typ != tPtrBlock {
					continue
				}
				ptr, err := decodePointerBlock(be.value)
				if err != nil {
					return nil, err
				}
				group.Pointers = append(group.Pointers, *ptr)
			}
		}
	}
	if !hasPointers {
		return nil, fmt.Errorf("flic: HashGroup without pointers")
	}
	return group, nil
}

func decodePointerBlock(value []byte) (*Pointer, error) {
	ptr := &Pointer{}
	hasPtr := false
	r := &tlvReader{buf: value}
	for !r.eof() {
		elem, err := r.next()
		if err != nil {
			return nil, err
		}
		switch elem.typ {
		case tSizeAnnotation:
			v, err := decodeInteger(elem.value)
			if err != nil {
				return nil, err
			}
			ptr.Size = &v
		case tSegmentIDAnnotation:
			v, err := decodeInteger(elem.value)
			if err != nil {
				return nil, err
			}
			ptr.SegmentID = &v
		case tLink:
			inner := &tlvReader{buf: elem.value}
			if inner.eof() {
				return nil, fmt.Errorf("flic: empty link annotation")
			}
			ne, err := inner.next()
			if err != nil {
				return nil, err
			}
			if ne.typ != tName {
				return nil, fmt.Errorf("flic: link annotation is not a Name")
			}
			name, err := enc.NameFromBytes(ne.raw)
			if err != nil {
				return nil, err
			}
			ptr.Link = name
		case tPtr:
			hr := &tlvReader{buf: elem.value}
			if hr.eof() {
				return nil, fmt.Errorf("flic: empty pointer")
			}
			he, err := hr.next()
			if err != nil {
				return nil, err
			}
			if he.typ != tHashValue {
				return nil, fmt.Errorf("flic: pointer is not a hash value")
			}
			d, err := digestFromBytes(he.value)
			if err != nil {
				return nil, err
			}
			ptr.Hash = d
			hasPtr = true
		}
	}
	if !hasPtr {
		return nil, fmt.Errorf("flic: pointer block without a pointer")
	}
	return ptr, nil
}

func digestFromBytes(b []byte) (Digest, error) {
	var d Digest
	if len(b) != 32 {
		return d, fmt.Errorf("flic: hash value is %d bytes, want 32", len(b))
	}
	copy(d[:], b)
	return d, nil
}

func decodeSecurityCtx(value []byte) (*SecurityCtx, error) {
	r := &tlvReader{buf: value}
	if r.eof() {
		return nil, fmt.Errorf("flic: empty SecurityCtx")
	}
	elem, err := r.next()
	if err != nil {
		return nil, err
	}
	switch elem.typ {
	case tAeadCtx:
		aead, err := decodeAeadData(elem.value)
		if err != nil {
			return nil, err
		}
		return &SecurityCtx{Aead: aead}, nil
	case tRsaOaepCtx:
		aead, err := decodeAeadData(elem.value)
		if err != nil {
			return nil, err
		}
		rsa := &RsaOaepCtx{Aead: *aead}
		rr := &tlvReader{buf: elem.value}
		for !rr.eof() {
			f, err := rr.next()
			if err != nil {
				return nil, err
			}
			switch f.typ {
			case tKeyID:
				rsa.KeyID = append([]byte(nil), f.value...)
			case tLink:
				inner := &tlvReader{buf: f.value}
				if !inner.eof() {
					ne, err := inner.next()
					if err == nil && ne.typ == tName {
						if n, err := enc.NameFromBytes(ne.raw); err == nil {
							rsa.KeyLink = n
						}
					}
				}
			case tHashAlg:
				v, err := decodeInteger(f.value)
				if err != nil {
					return nil, err
				}
				rsa.HashAlg = &v
			case tWrappedKey:
				rsa.WrappedKey = append([]byte(nil), f.value...)
			}
		}
		return &SecurityCtx{RsaOaep: rsa}, nil
	default:
		return nil, fmt.Errorf("flic: unknown security context type")
	}
}

func decodeAeadData(value []byte) (*AeadCtx, error) {
	ctx := &AeadCtx{}
	hasKeyNum, hasNonce, hasMode := false, false, false
	r := &tlvReader{buf: value}
	for !r.eof() {
		elem, err := r.next()
		if err != nil {
			return nil, err
		}
		switch elem.typ {
		case tKeyNum:
			v, err := decodeInteger(elem.value)
			if err != nil {
				return nil, err
			}
			ctx.KeyNum = v
			hasKeyNum = true
		case tNonce:
			ctx.Nonce = append([]byte(nil), elem.value...)
			hasNonce = true
		case tAeadMode:
			v, err := decodeInteger(elem.value)
			if err != nil {
				return nil, err
			}
			ctx.Mode = AeadMode(v)
			hasMode = true
		case tKdfData:
			kdf := &KdfData{}
			kr := &tlvReader{buf: elem.value}
			for !kr.eof() {
				f, err := kr.next()
				if err != nil {
					return nil, err
				}
				switch f.typ {
				case tKdfAlg:
					v, err := decodeInteger(f.value)
					if err != nil {
						return nil, err
					}
					kdf.Alg = v
				case tKdfInfo:
					kdf.Info = append([]byte(nil), f.value...)
				}
			}
			ctx.Kdf = kdf
		}
	}
	if !hasKeyNum || !hasNonce || !hasMode {
		return nil, fmt.Errorf("flic: incomplete AEADCtx")
	}
	return ctx, nil
}
