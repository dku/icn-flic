package flic

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"fmt"
)

func encodeHeader(typ uint64, length uint64) []byte {
	var out []byte
	out = putVarNumber(out, typ)
	out = putVarNumber(out, length)
	return out
}

func encodeSecurityCtx(ctx *AeadCtx) ([]byte, error) {
	if ctx == nil {
		return nil, fmt.Errorf("flic: nil AEAD context")
	}
	a := &tlvWriter{}
	a.integer(tKeyNum, ctx.KeyNum)
	a.tlv(tNonce, ctx.Nonce)
	a.integer(tAeadMode, uint64(ctx.Mode))
	if ctx.Kdf != nil {
		k := &tlvWriter{}
		k.integer(tKdfAlg, ctx.Kdf.Alg)
		if ctx.Kdf.Info != nil {
			k.tlv(tKdfInfo, ctx.Kdf.Info)
		}
		a.tlv(tKdfData, k.buf)
	}
	algorithm := &tlvWriter{}
	algorithm.tlv(tAeadCtx, a.buf)
	out := &tlvWriter{}
	out.tlv(tSecurityCtx, algorithm.buf)
	return out.buf, nil
}

func aeadCipher(mode AeadMode, key []byte) (cipher.AEAD, error) {
	switch mode {
	case AeadAES128GCM:
		if len(key) != 16 {
			return nil, fmt.Errorf("flic: AES-128-GCM requires a 16-byte key")
		}
	case AeadAES256GCM:
		if len(key) != 32 {
			return nil, fmt.Errorf("flic: AES-256-GCM requires a 32-byte key")
		}
	default:
		return nil, fmt.Errorf("flic: AEAD mode not supported (only AES-GCM is implemented)")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// RandomNonce returns a 12-byte AEAD nonce.
func RandomNonce() ([]byte, error) {
	nonce := make([]byte, 12)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return nonce, nil
}

// EncodeEncryptedManifest encrypts a Node per draft Section 3.8.1.
func EncodeEncryptedManifest(node *Node, ctx *AeadCtx, key []byte) ([]byte, error) {
	if ctx == nil {
		return nil, fmt.Errorf("flic: nil AEAD context")
	}
	if len(ctx.Nonce) != 12 {
		return nil, fmt.Errorf("flic: AEAD nonce must be 12 bytes")
	}
	aead, err := aeadCipher(ctx.Mode, key)
	if err != nil {
		return nil, err
	}
	securityCtx, err := encodeSecurityCtx(ctx)
	if err != nil {
		return nil, err
	}
	nodeBody, err := encodeNodeBody(node)
	if err != nil {
		return nil, err
	}
	nodeHeader := encodeHeader(tNode, uint64(len(nodeBody)))

	aad := make([]byte, 0, len(securityCtx)+len(nodeHeader))
	aad = append(aad, securityCtx...)
	aad = append(aad, nodeHeader...)

	sealed := aead.Seal(nil, ctx.Nonce, nodeBody, aad)
	tagLen := aead.Overhead()
	ciphertext := sealed[:len(sealed)-tagLen]
	tag := sealed[len(sealed)-tagLen:]

	encryptedHeader := encodeHeader(tEncryptedNode, uint64(len(ciphertext)))
	tagHeader := encodeHeader(tAuthTag, uint64(len(tag)))

	out := make([]byte, 0, len(securityCtx)+len(encryptedHeader)+len(ciphertext)+len(tagHeader)+len(tag))
	out = append(out, securityCtx...)
	out = append(out, encryptedHeader...)
	out = append(out, ciphertext...)
	out = append(out, tagHeader...)
	out = append(out, tag...)
	return out, nil
}

// DecodeEncryptedManifest decrypts and decodes an encrypted manifest payload.
func DecodeEncryptedManifest(payload []byte, key []byte) (*Manifest, error) {
	m, err := DecodeManifest(payload)
	if err != nil {
		return nil, err
	}
	if m.SecurityCtx == nil || m.SecurityCtx.Aead == nil || len(m.EncryptedNode) == 0 || len(m.AuthTag) == 0 {
		return nil, fmt.Errorf("flic: manifest is not encrypted")
	}
	ctx := m.SecurityCtx.Aead
	if len(ctx.Nonce) != 12 {
		return nil, fmt.Errorf("flic: AEAD nonce must be 12 bytes")
	}
	aead, err := aeadCipher(ctx.Mode, key)
	if err != nil {
		return nil, err
	}

	// Locate the EncryptedNode TLV so the AAD can be reconstructed with the
	// Node type and length, as specified by the in-place encryption scheme.
	rawStart := 0
	found := false
	r := &tlvReader{buf: payload}
	for !r.eof() {
		elem, err := r.next()
		if err != nil {
			return nil, err
		}
		if elem.typ == tEncryptedNode {
			rawStart = r.pos - len(elem.raw)
			found = true
			break
		}
	}
	if !found {
		return nil, fmt.Errorf("flic: manifest has no EncryptedNode")
	}

	aad := make([]byte, 0, rawStart+9)
	aad = append(aad, payload[:rawStart]...)
	aad = append(aad, encodeHeader(tNode, uint64(len(m.EncryptedNode)))...)

	sealed := make([]byte, 0, len(m.EncryptedNode)+len(m.AuthTag))
	sealed = append(sealed, m.EncryptedNode...)
	sealed = append(sealed, m.AuthTag...)
	plaintext, err := aead.Open(nil, ctx.Nonce, sealed, aad)
	if err != nil {
		return nil, fmt.Errorf("flic: AEAD authentication failed")
	}
	node, err := DecodeNode(plaintext)
	if err != nil {
		return nil, err
	}
	m.Node = *node
	m.EncryptedNode = nil
	return m, nil
}
