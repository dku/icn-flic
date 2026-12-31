#pragma once

#include "ndn-flic/flic.hpp"

#include <ndn-cxx/data.hpp>
#include <ndn-cxx/security/key-chain.hpp>
#include <ndn-cxx/security/signing-info.hpp>

#include <functional>

namespace ndn::flic {

/// Encode a plaintext manifest payload (the Data Content).
std::vector<uint8_t>
encodeManifest(const Manifest& manifest);

/// Decode a plaintext manifest payload.  Throws Error for encrypted manifests.
Manifest
decodeManifest(span<const uint8_t> payload);

std::vector<uint8_t>
encodeNode(const Node& node);

Node
decodeNode(span<const uint8_t> payload);

/// A signer abstraction so the builder can use a real key or DigestSha256.
class Signer
{
public:
  virtual ~Signer() = default;
  virtual void sign(Data& data) = 0;
  virtual bool isDigestSha256() const { return false; }
};

/// DigestSha256 signer (self-certifying object, no key needed).
class DigestSha256Signer final : public Signer
{
public:
  DigestSha256Signer();
  void sign(Data& data) override;
  bool isDigestSha256() const override { return true; }

private:
  security::KeyChain m_keyChain;
};

/// Sign with an ndn-cxx KeyChain (e.g. a real publisher key).
class KeyChainSigner final : public Signer
{
public:
  KeyChainSigner(security::KeyChain& keyChain, const security::SigningInfo& info = security::SigningInfo());
  void sign(Data& data) override;

private:
  security::KeyChain& m_keyChain;
  security::SigningInfo m_info;
};

/// Create a Data object with the FLIC ContentType (1024).
Data
makeFlicData(const Name& name, span<const uint8_t> content, Signer& signer);

/// Create a Data object with ContentType Blob.
Data
makeBlobData(const Name& name, span<const uint8_t> content, Signer& signer);

/// Parse a Data packet from its wire encoding.
Data
parseData(span<const uint8_t> wire);

/// SHA-256 over the complete Data packet, i.e. the NDN implicit digest.
Digest
implicitDigest(const Data& data);

inline bool
isManifest(const Data& data)
{
  return data.getContentType() == ndn::tlv::ContentType_Flic;
}

/// AEAD encryption (draft Section 3.8.1), AES-256-GCM with a 12-byte nonce.
std::vector<uint8_t>
encodeEncryptedManifest(const Node& node, const AeadCtx& ctx, span<const uint8_t> key);

/// Decrypt and decode an encrypted manifest.
Manifest
decodeEncryptedManifest(span<const uint8_t> payload, span<const uint8_t> key);

} // namespace ndn::flic
