#include "ndn-flic/codec.hpp"
#include "ndn-flic/tlv.hpp"

#include <ndn-cxx/encoding/block.hpp>
#include <ndn-cxx/util/sha256.hpp>

#include <openssl/evp.h>

#include <algorithm>
#include <cstring>

namespace ndn::flic {
namespace {

template<typename T>
span<const uint8_t>
asSpan(const T& container)
{
  return span<const uint8_t>(container.data(), container.size());
}

void
putVarNumber(std::vector<uint8_t>& out, uint64_t value)
{
  if (value < 253) {
    out.push_back(static_cast<uint8_t>(value));
  }
  else if (value <= 0xFFFF) {
    out.push_back(0xFD);
    out.push_back(static_cast<uint8_t>(value >> 8));
    out.push_back(static_cast<uint8_t>(value));
  }
  else if (value <= 0xFFFFFFFF) {
    out.push_back(0xFE);
    for (int i = 3; i >= 0; --i) {
      out.push_back(static_cast<uint8_t>(value >> (8 * i)));
    }
  }
  else {
    out.push_back(0xFF);
    for (int i = 7; i >= 0; --i) {
      out.push_back(static_cast<uint8_t>(value >> (8 * i)));
    }
  }
}

std::vector<uint8_t>
encodeInteger(uint64_t value)
{
  unsigned n = 1;
  while (n < 8 && (value >> (8 * n)) != 0) {
    ++n;
  }
  std::vector<uint8_t> out(n);
  for (unsigned i = 0; i < n; ++i) {
    out[n - 1 - i] = static_cast<uint8_t>(value >> (8 * i));
  }
  return out;
}

uint64_t
decodeInteger(span<const uint8_t> value)
{
  if (value.empty() || value.size() > 8) {
    NDN_THROW(Error("invalid FLIC INTEGER length"));
  }
  uint64_t result = 0;
  for (uint8_t b : value) {
    result = (result << 8) | b;
  }
  return result;
}

class Writer
{
public:
  std::vector<uint8_t> buf;

  void
  raw(span<const uint8_t> bytes)
  {
    buf.insert(buf.end(), bytes.begin(), bytes.end());
  }

  void
  raw(const std::vector<uint8_t>& bytes)
  {
    raw(asSpan(bytes));
  }

  void
  tlv(uint64_t type, span<const uint8_t> value)
  {
    putVarNumber(buf, type);
    putVarNumber(buf, value.size());
    raw(value);
  }

  void
  tlv(uint64_t type, const std::vector<uint8_t>& value)
  {
    tlv(type, asSpan(value));
  }

  void
  empty(uint64_t type)
  {
    tlv(type, span<const uint8_t>());
  }

  void
  integer(uint64_t type, uint64_t value)
  {
    tlv(type, encodeInteger(value));
  }

  void
  digest(uint64_t type, const Digest& value)
  {
    tlv(type, span<const uint8_t>(value.data(), value.size()));
  }
};

struct Element
{
  uint64_t type;
  span<const uint8_t> value;
  span<const uint8_t> raw;
};

class Reader
{
public:
  explicit
  Reader(span<const uint8_t> buffer)
    : m_buffer(buffer)
  {
  }

  bool
  eof() const
  {
    return m_pos >= m_buffer.size();
  }

  Element
  next()
  {
    size_t start = m_pos;
    uint64_t type = readVarNumber();
    uint64_t length = readVarNumber();
    if (length > m_buffer.size() - m_pos) {
      NDN_THROW(Error("truncated FLIC TLV"));
    }
    auto value = m_buffer.subspan(m_pos, length);
    m_pos += length;
    return Element{type, value, m_buffer.subspan(start, m_pos - start)};
  }

private:
  uint64_t
  readVarNumber()
  {
    if (m_pos >= m_buffer.size()) {
      NDN_THROW(Error("truncated FLIC TLV type or length"));
    }
    uint8_t first = m_buffer[m_pos++];
    if (first < 0xFD) {
      return first;
    }
    size_t extra = first == 0xFD ? 2 : first == 0xFE ? 4 : 8;
    if (m_buffer.size() - m_pos < extra) {
      NDN_THROW(Error("truncated FLIC TLV type or length"));
    }
    uint64_t value = 0;
    for (size_t i = 0; i < extra; ++i) {
      value = (value << 8) | m_buffer[m_pos++];
    }
    return value;
  }

private:
  span<const uint8_t> m_buffer;
  size_t m_pos = 0;
};

void
writeRawName(Writer& out, const Name& name)
{
  Block block = name.wireEncode();
  out.raw(span<const uint8_t>(block.data(), block.size()));
}

void
writeLocators(Writer& out, const std::vector<Name>& locators)
{
  Writer inner;
  for (const auto& locator : locators) {
    Block block = locator.wireEncode();
    inner.tlv(tlv::Link, span<const uint8_t>(block.data(), block.size()));
  }
  out.tlv(tlv::Locators, inner.buf);
}

Name
readName(span<const uint8_t> raw)
{
  Name name;
  name.wireDecode(Block(raw));
  return name;
}

std::vector<Name>
readLocators(span<const uint8_t> value)
{
  std::vector<Name> locators;
  Reader reader(value);
  while (!reader.eof()) {
    auto element = reader.next();
    if (element.type == tlv::Link || element.type == tlv::NameTlv) {
      // Link wraps a Name TLV; accept a bare Name TLV too.
      span<const uint8_t> nameRaw = element.raw;
      if (element.type == tlv::Link) {
        Reader inner(element.value);
        if (inner.eof()) {
          NDN_THROW(Error("empty FLIC locator"));
        }
        auto nameElement = inner.next();
        if (nameElement.type != tlv::NameTlv) {
          NDN_THROW(Error("FLIC locator is not an NDN Name"));
        }
        nameRaw = nameElement.raw;
      }
      locators.push_back(readName(nameRaw));
    }
    // Unknown locator types are skipped.
  }
  return locators;
}

std::vector<uint8_t>
encodeNcDef(const NameConstructor& nc)
{
  Writer def;
  def.integer(tlv::NcId, nc.ncId);

  Writer schema;
  if (nc.schema == Schema::Hash) {
    if (!nc.locators.empty()) {
      writeLocators(schema, nc.locators);
    }
    if (!nc.protocolFlags.empty()) {
      schema.tlv(tlv::ProtocolFlags, nc.protocolFlags);
    }
    def.tlv(tlv::HashSchema, schema.buf);
  }
  else if (nc.schema == Schema::Prefix) {
    writeRawName(schema, nc.prefix);
    if (!nc.locators.empty()) {
      writeLocators(schema, nc.locators);
    }
    if (!nc.protocolFlags.empty()) {
      schema.tlv(tlv::ProtocolFlags, nc.protocolFlags);
    }
    def.tlv(tlv::PrefixSchema, schema.buf);
  }
  else {
    writeRawName(schema, nc.prefix);
    schema.integer(tlv::SuffixType, nc.suffixType);
    if (!nc.locators.empty()) {
      writeLocators(schema, nc.locators);
    }
    if (!nc.protocolFlags.empty()) {
      schema.tlv(tlv::ProtocolFlags, nc.protocolFlags);
    }
    def.tlv(tlv::SegmentedSchema, schema.buf);
  }

  Writer out;
  out.tlv(tlv::NcDef, def.buf);
  return out.buf;
}

void
writeNodeData(Writer& out, const NodeData& data)
{
  if (data.subtreeSize) {
    out.integer(tlv::SubtreeSize, *data.subtreeSize);
  }
  if (data.subtreeDigest) {
    out.digest(tlv::SubtreeDigest, *data.subtreeDigest);
  }
  if (!data.locators.empty()) {
    writeLocators(out, data.locators);
  }
  for (const auto& nc : data.ncDefs) {
    out.raw(encodeNcDef(nc));
  }
}

void
writeGroupData(Writer& out, const GroupData& data)
{
  if (data.ncId) {
    out.integer(tlv::NcId, *data.ncId);
  }
  if (data.leafSize) {
    out.integer(tlv::LeafSize, *data.leafSize);
  }
  if (data.leafDigest) {
    out.digest(tlv::LeafDigest, *data.leafDigest);
  }
  if (data.subtreeSize) {
    out.integer(tlv::SubtreeSize, *data.subtreeSize);
  }
  if (data.subtreeDigest) {
    out.digest(tlv::SubtreeDigest, *data.subtreeDigest);
  }
  if (data.startSegmentId) {
    out.integer(tlv::StartSegmentId, *data.startSegmentId);
  }
  if (!data.locators.empty()) {
    writeLocators(out, data.locators);
  }
}

std::vector<uint8_t>
encodeHashGroup(const HashGroup& group)
{
  Writer body;

  Writer groupData;
  writeGroupData(groupData, group.data);
  if (!groupData.buf.empty()) {
    body.tlv(tlv::GroupData, groupData.buf);
  }

  bool annotated = false;
  for (const auto& ptr : group.pointers) {
    annotated = annotated || ptr.segmentId || ptr.size || ptr.link;
  }

  if (!annotated) {
    Writer ptrs;
    for (const auto& ptr : group.pointers) {
      Writer hash;
      hash.digest(tlv::HashValue, ptr.hash);
      ptrs.tlv(tlv::Ptr, hash.buf);
    }
    body.tlv(tlv::Ptrs, ptrs.buf);
  }
  else {
    Writer blocks;
    for (const auto& ptr : group.pointers) {
      Writer block;
      if (ptr.size) {
        block.integer(tlv::SizeAnnotation, *ptr.size);
      }
      if (ptr.segmentId) {
        block.integer(tlv::SegmentIdAnnotation, *ptr.segmentId);
      }
      if (ptr.link) {
        Block nameBlock = ptr.link->wireEncode();
        block.tlv(tlv::Link, span<const uint8_t>(nameBlock.data(), nameBlock.size()));
      }
      Writer hash;
      hash.digest(tlv::HashValue, ptr.hash);
      block.tlv(tlv::Ptr, hash.buf);
      blocks.tlv(tlv::PtrBlock, block.buf);
    }
    body.tlv(tlv::AnnotatedPtrs, blocks.buf);
  }

  Writer out;
  out.tlv(tlv::HashGroup, body.buf);
  return out.buf;
}

NameConstructor
decodeNcDef(span<const uint8_t> value)
{
  NameConstructor nc;
  bool hasId = false;
  bool hasSchema = false;
  Reader reader(value);
  while (!reader.eof()) {
    auto element = reader.next();
    if (element.type == tlv::NcId) {
      nc.ncId = decodeInteger(element.value);
      hasId = true;
    }
    else if (element.type == tlv::HashSchema || element.type == tlv::PrefixSchema ||
             element.type == tlv::SegmentedSchema) {
      hasSchema = true;
      if (element.type == tlv::HashSchema) {
        nc.schema = Schema::Hash;
      }
      else if (element.type == tlv::PrefixSchema) {
        nc.schema = Schema::Prefix;
      }
      else {
        nc.schema = Schema::Segmented;
      }
      Reader schemaReader(element.value);
      while (!schemaReader.eof()) {
        auto field = schemaReader.next();
        if (field.type == tlv::NameTlv) {
          nc.prefix = readName(field.raw);
        }
        else if (field.type == tlv::SuffixType) {
          uint64_t suffixType = decodeInteger(field.value);
          if (suffixType > 0xFFFFFFFF) {
            NDN_THROW(Error("FLIC suffix component type out of range"));
          }
          nc.suffixType = static_cast<uint32_t>(suffixType);
        }
        else if (field.type == tlv::Locators) {
          nc.locators = readLocators(field.value);
        }
        else if (field.type == tlv::ProtocolFlags) {
          nc.protocolFlags.assign(field.value.begin(), field.value.end());
        }
      }
    }
    // Unknown fields are skipped.
  }
  if (!hasId || !hasSchema) {
    NDN_THROW(Error("incomplete FLIC NcDef"));
  }
  if (nc.schema == Schema::Segmented && nc.suffixType == 0) {
    NDN_THROW(Error("segmented FLIC NcDef without suffix component type"));
  }
  return nc;
}

NodeData
decodeNodeData(span<const uint8_t> value)
{
  NodeData data;
  Reader reader(value);
  while (!reader.eof()) {
    auto element = reader.next();
    switch (element.type) {
      case tlv::SubtreeSize:
        data.subtreeSize = decodeInteger(element.value);
        break;
      case tlv::SubtreeDigest:
        data.subtreeDigest = toDigest(element.value);
        break;
      case tlv::Locators:
        data.locators = readLocators(element.value);
        break;
      case tlv::NcDef:
        data.ncDefs.push_back(decodeNcDef(element.value));
        break;
      default:
        break;
    }
  }
  return data;
}

GroupData
decodeGroupData(span<const uint8_t> value)
{
  GroupData data;
  Reader reader(value);
  while (!reader.eof()) {
    auto element = reader.next();
    switch (element.type) {
      case tlv::NcId:
        data.ncId = decodeInteger(element.value);
        break;
      case tlv::LeafSize:
        data.leafSize = decodeInteger(element.value);
        break;
      case tlv::LeafDigest:
        data.leafDigest = toDigest(element.value);
        break;
      case tlv::SubtreeSize:
        data.subtreeSize = decodeInteger(element.value);
        break;
      case tlv::SubtreeDigest:
        data.subtreeDigest = toDigest(element.value);
        break;
      case tlv::StartSegmentId:
        data.startSegmentId = decodeInteger(element.value);
        break;
      case tlv::Locators:
        data.locators = readLocators(element.value);
        break;
      default:
        break;
    }
  }
  return data;
}

Pointer
decodePointerBlock(span<const uint8_t> value)
{
  Pointer ptr;
  bool hasPtr = false;
  Reader reader(value);
  while (!reader.eof()) {
    auto element = reader.next();
    switch (element.type) {
      case tlv::SizeAnnotation:
        ptr.size = decodeInteger(element.value);
        break;
      case tlv::SegmentIdAnnotation:
        ptr.segmentId = decodeInteger(element.value);
        break;
      case tlv::Link: {
        Reader linkReader(element.value);
        if (linkReader.eof()) {
          NDN_THROW(Error("empty FLIC link annotation"));
        }
        auto nameElement = linkReader.next();
        if (nameElement.type != tlv::NameTlv) {
          NDN_THROW(Error("FLIC link annotation is not an NDN Name"));
        }
        ptr.link = readName(nameElement.raw);
        break;
      }
      case tlv::Ptr: {
        Reader hashReader(element.value);
        if (hashReader.eof()) {
          NDN_THROW(Error("empty FLIC pointer"));
        }
        auto hashElement = hashReader.next();
        if (hashElement.type != tlv::HashValue) {
          NDN_THROW(Error("FLIC pointer is not an ImplicitSha256Digest"));
        }
        ptr.hash = toDigest(hashElement.value);
        hasPtr = true;
        break;
      }
      default:
        break;
    }
  }
  if (!hasPtr) {
    NDN_THROW(Error("FLIC pointer block without a pointer"));
  }
  return ptr;
}

HashGroup
decodeHashGroup(span<const uint8_t> value)
{
  HashGroup group;
  bool hasPointers = false;
  Reader reader(value);
  while (!reader.eof()) {
    auto element = reader.next();
    switch (element.type) {
      case tlv::GroupData:
        group.data = decodeGroupData(element.value);
        break;
      case tlv::Ptrs: {
        hasPointers = true;
        Reader ptrs(element.value);
        while (!ptrs.eof()) {
          auto ptrElement = ptrs.next();
          if (ptrElement.type != tlv::Ptr) {
            continue;
          }
          Reader hashReader(ptrElement.value);
          if (hashReader.eof()) {
            NDN_THROW(Error("empty FLIC pointer"));
          }
          auto hashElement = hashReader.next();
          if (hashElement.type != tlv::HashValue) {
            NDN_THROW(Error("FLIC pointer is not an ImplicitSha256Digest"));
          }
          Pointer ptr;
          ptr.hash = toDigest(hashElement.value);
          group.pointers.push_back(ptr);
        }
        break;
      }
      case tlv::AnnotatedPtrs: {
        hasPointers = true;
        Reader blocks(element.value);
        while (!blocks.eof()) {
          auto block = blocks.next();
          if (block.type != tlv::PtrBlock) {
            continue;
          }
          group.pointers.push_back(decodePointerBlock(block.value));
        }
        break;
      }
      default:
        break;
    }
  }
  if (!hasPointers) {
    NDN_THROW(Error("FLIC HashGroup without pointers"));
  }
  return group;
}

AeadCtx
decodeAeadData(Reader& reader, bool& sawKeyNum, bool& sawNonce, bool& sawMode)
{
  AeadCtx ctx;
  bool hasKdf = false;
  while (!reader.eof()) {
    auto element = reader.next();
    switch (element.type) {
      case tlv::KeyNum:
        ctx.keyNum = decodeInteger(element.value);
        sawKeyNum = true;
        break;
      case tlv::Nonce:
        ctx.nonce.assign(element.value.begin(), element.value.end());
        sawNonce = true;
        break;
      case tlv::AeadMode:
        ctx.mode = static_cast<AeadMode>(decodeInteger(element.value));
        sawMode = true;
        break;
      case tlv::KdfData: {
        KdfData kdf;
        Reader kdfReader(element.value);
        while (!kdfReader.eof()) {
          auto field = kdfReader.next();
          if (field.type == tlv::KdfAlg) {
            kdf.alg = decodeInteger(field.value);
          }
          else if (field.type == tlv::KdfInfo) {
            kdf.info = std::vector<uint8_t>(field.value.begin(), field.value.end());
          }
        }
        ctx.kdf = std::move(kdf);
        hasKdf = true;
        break;
      }
      default:
        break;
    }
  }
  (void)hasKdf;
  return ctx;
}

SecurityCtx
decodeSecurityCtx(span<const uint8_t> value)
{
  SecurityCtx ctx;
  Reader reader(value);
  if (reader.eof()) {
    NDN_THROW(Error("empty FLIC SecurityCtx"));
  }
  auto element = reader.next();
  if (element.type == tlv::AeadCtx) {
    Reader inner(element.value);
    bool sawKeyNum = false, sawNonce = false, sawMode = false;
    ctx.algorithm = decodeAeadData(inner, sawKeyNum, sawNonce, sawMode);
    if (!sawKeyNum || !sawNonce || !sawMode) {
      NDN_THROW(Error("incomplete FLIC AEADCtx"));
    }
  }
  else if (element.type == tlv::RsaOaepCtx) {
    Reader inner(element.value);
    bool sawKeyNum = false, sawNonce = false, sawMode = false;
    RsaOaepCtx rsa;
    rsa.aead = decodeAeadData(inner, sawKeyNum, sawNonce, sawMode);
    if (!sawKeyNum || !sawNonce || !sawMode) {
      NDN_THROW(Error("incomplete FLIC RsaOaepCtx"));
    }
    ctx.algorithm = std::move(rsa);
  }
  else {
    NDN_THROW(Error("unknown FLIC security context algorithm"));
  }
  return ctx;
}

} // namespace

std::string
toHex(span<const uint8_t> bytes)
{
  static const char* digits = "0123456789abcdef";
  std::string result;
  result.reserve(bytes.size() * 2);
  for (uint8_t b : bytes) {
    result.push_back(digits[b >> 4]);
    result.push_back(digits[b & 0x0F]);
  }
  return result;
}

Digest
toDigest(span<const uint8_t> bytes)
{
  if (bytes.size() != 32) {
    NDN_THROW(Error("FLIC hash value is not 32 bytes"));
  }
  Digest digest{};
  std::copy(bytes.begin(), bytes.end(), digest.begin());
  return digest;
}

std::vector<uint8_t>
encodeNodeBody(const Node& node)
{
  Writer body;

  Writer nodeData;
  writeNodeData(nodeData, node.data);
  if (!nodeData.buf.empty()) {
    body.tlv(tlv::NodeData, nodeData.buf);
  }

  for (const auto& group : node.groups) {
    body.raw(encodeHashGroup(group));
  }

  if (!node.pad.empty()) {
    body.tlv(tlv::Pad, node.pad);
  }

  return body.buf;
}

std::vector<uint8_t>
encodeNode(const Node& node)
{
  auto body = encodeNodeBody(node);
  Writer out;
  out.tlv(tlv::Node, body);
  return out.buf;
}

Node
decodeNode(span<const uint8_t> payload)
{
  Node node;
  Reader reader(payload);
  bool hasGroups = false;
  while (!reader.eof()) {
    auto element = reader.next();
    switch (element.type) {
      case tlv::NodeData:
        node.data = decodeNodeData(element.value);
        break;
      case tlv::HashGroup:
        node.groups.push_back(decodeHashGroup(element.value));
        hasGroups = true;
        break;
      case tlv::Pad:
        node.pad.assign(element.value.begin(), element.value.end());
        break;
      default:
        break;
    }
  }
  if (!hasGroups) {
    NDN_THROW(Error("FLIC Node without HashGroups"));
  }
  return node;
}

std::vector<uint8_t>
encodeManifest(const Manifest& manifest)
{
  if (manifest.securityCtx || manifest.encryptedNode || manifest.authTag) {
    NDN_THROW(Error("encodeManifest only supports plaintext manifests"));
  }
  return encodeNode(manifest.node);
}

Manifest
decodeManifest(span<const uint8_t> payload)
{
  Manifest manifest;
  Reader reader(payload);
  bool hasNode = false;
  bool hasEncryptedNode = false;
  while (!reader.eof()) {
    auto element = reader.next();
    switch (element.type) {
      case tlv::SecurityCtx:
        manifest.securityCtx = decodeSecurityCtx(element.value);
        break;
      case tlv::Node:
        manifest.node = decodeNode(element.value);
        hasNode = true;
        break;
      case tlv::EncryptedNode:
        manifest.encryptedNode = std::vector<uint8_t>(element.value.begin(), element.value.end());
        hasEncryptedNode = true;
        break;
      case tlv::AuthTag:
        manifest.authTag = std::vector<uint8_t>(element.value.begin(), element.value.end());
        break;
      default:
        break;
    }
  }
  if (hasNode == hasEncryptedNode) {
    NDN_THROW(Error("FLIC manifest must contain exactly one Node or EncryptedNode"));
  }
  return manifest;
}

DigestSha256Signer::DigestSha256Signer()
  : m_keyChain("pib-memory:", "tpm-memory:")
{
}

void
DigestSha256Signer::sign(Data& data)
{
  m_keyChain.sign(data, security::SigningInfo(security::SigningInfo::SIGNER_TYPE_SHA256));
}

KeyChainSigner::KeyChainSigner(security::KeyChain& keyChain, const security::SigningInfo& info)
  : m_keyChain(keyChain)
  , m_info(info)
{
}

void
KeyChainSigner::sign(Data& data)
{
  m_keyChain.sign(data, m_info);
}

Data
makeFlicData(const Name& name, span<const uint8_t> content, Signer& signer)
{
  Data data(name);
  data.setContent(content);
  data.setContentType(ndn::tlv::ContentType_Flic);
  signer.sign(data);
  return data;
}

Data
makeBlobData(const Name& name, span<const uint8_t> content, Signer& signer)
{
  Data data(name);
  data.setContent(content);
  data.setContentType(ndn::tlv::ContentType_Blob);
  signer.sign(data);
  return data;
}

Data
parseData(span<const uint8_t> wire)
{
  return Data(Block(wire));
}

Digest
implicitDigest(const Data& data)
{
  const Block& wire = data.wireEncode();
  ndn::util::Sha256 sha;
  sha.update(span<const uint8_t>(wire.data(), wire.size()));
  auto digest = sha.computeDigest();
  return toDigest(span<const uint8_t>(digest->data(), digest->size()));
}

std::vector<uint8_t>
encodeHeader(uint64_t type, uint64_t length)
{
  std::vector<uint8_t> out;
  putVarNumber(out, type);
  putVarNumber(out, length);
  return out;
}

void
appendBytes(std::vector<uint8_t>& out, span<const uint8_t> bytes)
{
  out.insert(out.end(), bytes.begin(), bytes.end());
}

std::vector<uint8_t>
encodeSecurityCtx(const AeadCtx& aead)
{
  Writer a;
  a.integer(tlv::KeyNum, aead.keyNum);
  a.tlv(tlv::Nonce, aead.nonce);
  a.integer(tlv::AeadMode, static_cast<uint64_t>(aead.mode));
  if (aead.kdf) {
    Writer k;
    k.integer(tlv::KdfAlg, aead.kdf->alg);
    if (aead.kdf->info) {
      k.tlv(tlv::KdfInfo, *aead.kdf->info);
    }
    a.tlv(tlv::KdfData, k.buf);
  }

  Writer algorithm;
  algorithm.tlv(tlv::AeadCtx, a.buf);
  Writer out;
  out.tlv(tlv::SecurityCtx, algorithm.buf);
  return out.buf;
}

const EVP_CIPHER*
cipherFor(AeadMode mode, size_t keyLength)
{
  switch (mode) {
    case AeadMode::Aes128Gcm:
      if (keyLength != 16) NDN_THROW(Error("AES-128-GCM requires a 16-byte key"));
      return EVP_aes_128_gcm();
    case AeadMode::Aes256Gcm:
      if (keyLength != 32) NDN_THROW(Error("AES-256-GCM requires a 32-byte key"));
      return EVP_aes_256_gcm();
    default:
      NDN_THROW(Error("AEAD mode not supported (only AES-GCM is implemented)"));
  }
}

void
aeadEncrypt(AeadMode mode, span<const uint8_t> key, span<const uint8_t> nonce,
            span<const uint8_t> plaintext, span<const uint8_t> aad,
            std::vector<uint8_t>& ciphertext, std::vector<uint8_t>& tag)
{
  if (nonce.size() != 12) {
    NDN_THROW(Error("AEAD nonce must be 12 bytes"));
  }
  std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)> ctx(EVP_CIPHER_CTX_new(),
                                                                     EVP_CIPHER_CTX_free);
  if (!ctx) {
    NDN_THROW(Error("cannot allocate OpenSSL cipher context"));
  }
  if (EVP_EncryptInit_ex(ctx.get(), cipherFor(mode, key.size()), nullptr, nullptr, nullptr) != 1 ||
      EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN, static_cast<int>(nonce.size()), nullptr) != 1 ||
      EVP_EncryptInit_ex(ctx.get(), nullptr, nullptr, key.data(), nonce.data()) != 1) {
    NDN_THROW(Error("AEAD encryption initialization failed"));
  }

  int len = 0;
  if (!aad.empty() && EVP_EncryptUpdate(ctx.get(), nullptr, &len, aad.data(),
                                        static_cast<int>(aad.size())) != 1) {
    NDN_THROW(Error("AEAD AAD processing failed"));
  }
  ciphertext.resize(plaintext.size());
  int produced = 0;
  if (!plaintext.empty() &&
      EVP_EncryptUpdate(ctx.get(), ciphertext.data(), &len, plaintext.data(),
                        static_cast<int>(plaintext.size())) != 1) {
    NDN_THROW(Error("AEAD encryption failed"));
  }
  produced = len;
  if (EVP_EncryptFinal_ex(ctx.get(), ciphertext.data() + produced, &len) != 1) {
    NDN_THROW(Error("AEAD encryption finalization failed"));
  }
  ciphertext.resize(produced + len);

  tag.resize(16);
  if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_GET_TAG, static_cast<int>(tag.size()),
                          tag.data()) != 1) {
    NDN_THROW(Error("cannot read AEAD authentication tag"));
  }
}

void
aeadDecrypt(AeadMode mode, span<const uint8_t> key, span<const uint8_t> nonce,
            span<const uint8_t> ciphertext, span<const uint8_t> tag, span<const uint8_t> aad,
            std::vector<uint8_t>& plaintext)
{
  if (nonce.size() != 12) {
    NDN_THROW(Error("AEAD nonce must be 12 bytes"));
  }
  if (tag.size() != 16) {
    NDN_THROW(Error("AEAD authentication tag must be 16 bytes"));
  }
  std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)> ctx(EVP_CIPHER_CTX_new(),
                                                                     EVP_CIPHER_CTX_free);
  if (!ctx) {
    NDN_THROW(Error("cannot allocate OpenSSL cipher context"));
  }
  if (EVP_DecryptInit_ex(ctx.get(), cipherFor(mode, key.size()), nullptr, nullptr, nullptr) != 1 ||
      EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN, static_cast<int>(nonce.size()), nullptr) != 1 ||
      EVP_DecryptInit_ex(ctx.get(), nullptr, nullptr, key.data(), nonce.data()) != 1) {
    NDN_THROW(Error("AEAD decryption initialization failed"));
  }

  int len = 0;
  if (!aad.empty() && EVP_DecryptUpdate(ctx.get(), nullptr, &len, aad.data(),
                                        static_cast<int>(aad.size())) != 1) {
    NDN_THROW(Error("AEAD AAD processing failed"));
  }
  plaintext.resize(ciphertext.size());
  int produced = 0;
  if (!ciphertext.empty() &&
      EVP_DecryptUpdate(ctx.get(), plaintext.data(), &len, ciphertext.data(),
                        static_cast<int>(ciphertext.size())) != 1) {
    NDN_THROW(Error("AEAD decryption failed"));
  }
  produced = len;
  if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_TAG, static_cast<int>(tag.size()),
                          const_cast<uint8_t*>(tag.data())) != 1) {
    NDN_THROW(Error("cannot set AEAD authentication tag"));
  }
  if (EVP_DecryptFinal_ex(ctx.get(), plaintext.data() + produced, &len) != 1) {
    NDN_THROW(Error("AEAD authentication failed"));
  }
  plaintext.resize(produced + len);
}

std::vector<uint8_t>
encodeEncryptedManifest(const Node& node, const AeadCtx& aead, span<const uint8_t> key)
{
  if (aead.nonce.size() != 12) {
    NDN_THROW(Error("AEAD nonce must be 12 bytes"));
  }
  auto securityCtx = encodeSecurityCtx(aead);
  auto nodeBody = encodeNodeBody(node);

  auto nodeHeader = encodeHeader(tlv::Node, nodeBody.size());
  std::vector<uint8_t> aad = securityCtx;
  appendBytes(aad, span<const uint8_t>(nodeHeader.data(), nodeHeader.size()));

  std::vector<uint8_t> ciphertext;
  std::vector<uint8_t> tag;
  aeadEncrypt(aead.mode, key, span<const uint8_t>(aead.nonce.data(), aead.nonce.size()),
              span<const uint8_t>(nodeBody.data(), nodeBody.size()),
              span<const uint8_t>(aad.data(), aad.size()), ciphertext, tag);

  auto encryptedHeader = encodeHeader(tlv::EncryptedNode, ciphertext.size());
  auto tagHeader = encodeHeader(tlv::AuthTag, tag.size());

  std::vector<uint8_t> out;
  out.reserve(securityCtx.size() + encryptedHeader.size() + ciphertext.size() +
              tagHeader.size() + tag.size());
  appendBytes(out, span<const uint8_t>(securityCtx.data(), securityCtx.size()));
  appendBytes(out, span<const uint8_t>(encryptedHeader.data(), encryptedHeader.size()));
  appendBytes(out, span<const uint8_t>(ciphertext.data(), ciphertext.size()));
  appendBytes(out, span<const uint8_t>(tagHeader.data(), tagHeader.size()));
  appendBytes(out, span<const uint8_t>(tag.data(), tag.size()));
  return out;
}

Manifest
decodeEncryptedManifest(span<const uint8_t> payload, span<const uint8_t> key)
{
  Manifest manifest = decodeManifest(payload);
  if (!manifest.securityCtx || !manifest.encryptedNode || !manifest.authTag) {
    NDN_THROW(Error("manifest is not encrypted"));
  }
  auto* aead = std::get_if<AeadCtx>(&manifest.securityCtx->algorithm);
  if (!aead) {
    NDN_THROW(Error("RSA-OAEP encrypted manifests are not supported"));
  }
  if (aead->nonce.size() != 12) {
    NDN_THROW(Error("AEAD nonce must be 12 bytes"));
  }

  size_t rawStart = 0;
  bool found = false;
  Reader reader(payload);
  while (!reader.eof()) {
    auto element = reader.next();
    if (element.type == tlv::EncryptedNode) {
      rawStart = static_cast<size_t>(element.value.data() - payload.data()) -
                 (element.raw.size() - element.value.size());
      found = true;
      break;
    }
  }
  if (!found) {
    NDN_THROW(Error("manifest has no EncryptedNode"));
  }

  std::vector<uint8_t> aad(payload.data(), payload.data() + rawStart);
  auto nodeHeader = encodeHeader(tlv::Node, manifest.encryptedNode->size());
  appendBytes(aad, span<const uint8_t>(nodeHeader.data(), nodeHeader.size()));

  std::vector<uint8_t> plaintext;
  aeadDecrypt(aead->mode, key, span<const uint8_t>(aead->nonce.data(), aead->nonce.size()),
              span<const uint8_t>(manifest.encryptedNode->data(), manifest.encryptedNode->size()),
              span<const uint8_t>(manifest.authTag->data(), manifest.authTag->size()),
              span<const uint8_t>(aad.data(), aad.size()), plaintext);

  manifest.node = decodeNode(span<const uint8_t>(plaintext.data(), plaintext.size()));
  manifest.encryptedNode.reset();
  return manifest;
}

} // namespace ndn::flic
