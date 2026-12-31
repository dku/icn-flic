package flic

import (
	"crypto/sha256"
	"fmt"

	enc "github.com/named-data/ndnd/std/encoding"
	"github.com/named-data/ndnd/std/ndn"
	"github.com/named-data/ndnd/std/ndn/spec_2022"
	"github.com/named-data/ndnd/std/security/signer"
	"github.com/named-data/ndnd/std/types/optional"
)

var spec = spec_2022.Spec{}

// ContentTypeFLIC is the NDN ContentType for FLIC manifests.
const ContentTypeFLIC ndn.ContentType = 1024

// MakeData creates a signed NDN Data packet.
func MakeData(name enc.Name, content []byte, contentType ndn.ContentType, sig ndn.Signer) (enc.Wire, error) {
	if sig == nil {
		sig = signer.NewSha256Signer()
	}
	// ContentType Blob is the NDN default; both ndn-cxx and NDNd emit an empty
	// MetaInfo TLV in that case (no ContentType element), so mirror that here
	// to keep the encoding byte-identical.
	var ct optional.Optional[ndn.ContentType]
	if contentType == ndn.ContentTypeBlob {
		ct = optional.None[ndn.ContentType]()
	} else {
		ct = optional.Some(contentType)
	}
	ed, err := spec.MakeData(name, &ndn.DataConfig{
		ContentType: ct,
	}, enc.Wire{content}, sig)
	if err != nil {
		return nil, err
	}
	return ed.Wire, nil
}

// ParseData parses an NDN Data packet.
func ParseData(wire enc.Wire) (ndn.Data, error) {
	if len(wire) == 0 {
		return nil, fmt.Errorf("flic: empty Data packet")
	}
	d, _, err := spec.ReadData(enc.NewWireView(wire))
	if err != nil {
		return nil, err
	}
	return d, nil
}

// ImplicitDigest computes the SHA-256 digest over the complete Data packet.
func ImplicitDigest(wire enc.Wire) Digest {
	return Digest(sha256.Sum256(wire.Join()))
}

// IsManifest reports whether the Data packet carries a FLIC manifest.
func IsManifest(d ndn.Data) bool {
	ct, ok := d.ContentType().Get()
	return ok && ct == ContentTypeFLIC
}

// Content returns the Data Content bytes.
func Content(d ndn.Data) []byte {
	return d.Content().Join()
}

func appendSegment(prefix enc.Name, typ uint32, value uint64) enc.Name {
	return prefix.Append(enc.NewBytesComponent(enc.TLNum(typ), encodeInteger(value)))
}
