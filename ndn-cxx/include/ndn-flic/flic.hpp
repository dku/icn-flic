#pragma once

#include <ndn-cxx/name.hpp>

#include <array>
#include <cstdint>
#include <optional>
#include <stdexcept>
#include <string>
#include <variant>
#include <vector>

namespace ndn::flic {

class Error : public std::runtime_error
{
public:
  using std::runtime_error::runtime_error;
};

using Digest = std::array<uint8_t, 32>;

std::string
toHex(span<const uint8_t> bytes);

Digest
toDigest(span<const uint8_t> bytes);

/// Name constructor schema types (draft Section 3.3.2).
enum class Schema : uint8_t {
  Hash = 0,
  Prefix = 1,
  Segmented = 2,
};

/// A name constructor definition (NcDef), draft Section 3.3.
struct NameConstructor
{
  uint64_t ncId = 0;
  Schema schema = Schema::Hash;
  Name prefix;                    ///< Prefix/Segmented schema name
  uint32_t suffixType = 0;        ///< Segmented schema component type
  std::vector<Name> locators;     ///< ForwardingHint names
  std::vector<uint8_t> protocolFlags;
};

/// One pointer, optionally carrying annotations (draft Section 3.5).
struct Pointer
{
  Digest hash{};
  std::optional<uint64_t> segmentId; ///< SegmentIdAnnotation
  std::optional<uint64_t> size;      ///< SizeAnnotation, application octets
  std::optional<Name> link;          ///< LinkAnnotation
};

/// Per-HashGroup metadata (GroupData).
struct GroupData
{
  std::optional<uint64_t> ncId;
  std::optional<uint64_t> leafSize;
  std::optional<Digest> leafDigest;
  std::optional<uint64_t> subtreeSize;
  std::optional<Digest> subtreeDigest;
  std::optional<uint64_t> startSegmentId;
  std::vector<Name> locators;
};

struct HashGroup
{
  GroupData data;
  std::vector<Pointer> pointers;
};

/// Node-wide metadata (NodeData).
struct NodeData
{
  std::optional<uint64_t> subtreeSize;
  std::optional<Digest> subtreeDigest;
  std::vector<Name> locators;
  std::vector<NameConstructor> ncDefs;
};

/// An unencrypted manifest node.
struct Node
{
  NodeData data;
  std::vector<HashGroup> groups;
  std::vector<uint8_t> pad;
};

/// AEAD algorithms from RFC 5116.
enum class AeadMode : uint64_t {
  Aes128Gcm = 1,
  Aes256Gcm = 2,
  Aes128Ccm = 3,
  Aes256Ccm = 4,
};

struct KdfData
{
  uint64_t alg = 1; ///< HPKE KDF identifier (1 = HKDF-SHA256)
  std::optional<std::vector<uint8_t>> info;
};

struct AeadCtx
{
  uint64_t keyNum = 0;
  std::vector<uint8_t> nonce;
  AeadMode mode = AeadMode::Aes256Gcm;
  std::optional<KdfData> kdf;
};

struct RsaOaepWrapper
{
  std::optional<std::vector<uint8_t>> keyId;
  std::optional<Name> keyLink;
  std::optional<uint64_t> hashAlg;
  std::vector<uint8_t> wrappedKey;
};

struct RsaOaepCtx
{
  AeadCtx aead;
  std::optional<RsaOaepWrapper> wrapper;
};

struct SecurityCtx
{
  std::variant<AeadCtx, RsaOaepCtx> algorithm;
};

/// A FLIC manifest payload.  For an encrypted manifest, @c node is empty and
/// @c encryptedNode holds the ciphertext.
struct Manifest
{
  std::optional<SecurityCtx> securityCtx;
  Node node;
  std::optional<std::vector<uint8_t>> encryptedNode;
  std::optional<std::vector<uint8_t>> authTag;
};

} // namespace ndn::flic
