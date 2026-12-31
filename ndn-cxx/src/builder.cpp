#include "ndn-flic/builder.hpp"

#include <ndn-cxx/util/sha256.hpp>
#include <openssl/rand.h>

#include <algorithm>
#include <cmath>

namespace ndn::flic {
namespace {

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

Digest
sha256(span<const uint8_t> bytes)
{
  ndn::util::Sha256 hash;
  hash.update(bytes);
  auto digest = hash.computeDigest();
  Digest result{};
  std::copy(digest->begin(), digest->end(), result.begin());
  return result;
}

Name
appendSegment(const Name& prefix, uint32_t type, uint64_t value)
{
  Name name = prefix;
  auto encoded = encodeInteger(value);
  name.append(type, span<const uint8_t>(encoded.data(), encoded.size()));
  return name;
}

struct ManifestRecord
{
  Data data;
  Digest digest{};
  uint64_t startOffset = 0;
  uint64_t endOffset = 0;
  uint64_t firstChunk = 0;
  uint64_t lastChunk = 0; ///< exclusive
  uint64_t segmentId = 0;
};

ManifestRecord
makeRecord(Data data)
{
  ManifestRecord record;
  record.digest = implicitDigest(data);
  record.data = std::move(data);
  return record;
}

std::vector<uint8_t>
randomNonce()
{
  std::vector<uint8_t> nonce(12);
  if (RAND_bytes(nonce.data(), static_cast<int>(nonce.size())) != 1) {
    NDN_THROW(Error("cannot generate AEAD nonce"));
  }
  return nonce;
}

Data
makeManifestData(const Name& name, const Node& node, Signer& signer, const std::optional<AeadOptions>& encryption)
{
  std::vector<uint8_t> payload;
  if (encryption) {
    AeadCtx ctx;
    ctx.keyNum = encryption->keyNum;
    ctx.mode = encryption->mode;
    ctx.nonce = randomNonce();
    payload = encodeEncryptedManifest(node, ctx, span<const uint8_t>(encryption->key.data(), encryption->key.size()));
  }
  else {
    payload = encodeManifest(Manifest{std::nullopt, node, std::nullopt, std::nullopt});
  }
  return makeFlicData(name, span<const uint8_t>(payload.data(), payload.size()), signer);
}

Name
manifestObjectName(const BuildOptions& options, uint64_t segmentId)
{
  if (options.naming == Naming::Segmented) {
    return appendSegment(options.manifestPrefix, options.segmentType, segmentId);
  }
  return options.manifestPrefix;
}

Name
dataObjectName(const BuildOptions& options, uint64_t segmentId)
{
  if (options.naming == Naming::Segmented) {
    return appendSegment(options.dataPrefix, options.segmentType, segmentId);
  }
  return options.dataPrefix;
}

} // namespace

Collection
buildCollection(span<const uint8_t> input, const BuildOptions& options, Signer& rootSigner)
{
  if (options.chunkSize == 0 || options.dataPtrsPerManifest == 0) {
    NDN_THROW(Error("invalid FLIC build options"));
  }
  if (options.manifestPtrsPerManifest < 2) {
    NDN_THROW(Error("manifestPtrsPerManifest must be at least 2"));
  }
  if (options.naming != Naming::Prefix && options.dataPrefix.empty()) {
    NDN_THROW(Error("data prefix is required"));
  }
  if (options.naming != Naming::Prefix && options.manifestPrefix.empty()) {
    NDN_THROW(Error("manifest prefix is required"));
  }

  const uint64_t dataSize = input.size();
  const uint64_t chunkSize = options.chunkSize;
  const uint64_t chunkCount = std::max<uint64_t>(1, (dataSize + chunkSize - 1) / chunkSize);

  const uint64_t dataNcId = 1;
  const uint64_t manifestNcId = 2;

  DigestSha256Signer digestSigner;

  Collection collection;
  collection.dataSize = dataSize;

  std::vector<ManifestRecord> dataRecords;
  dataRecords.reserve(chunkCount);

  for (uint64_t i = 0; i < chunkCount; ++i) {
    uint64_t offset = std::min<uint64_t>(i * chunkSize, dataSize);
    uint64_t length = std::min<uint64_t>(chunkSize, dataSize - offset);
    auto content = input.subspan(offset, length);

    Name name = dataObjectName(options, i);
    Data data = makeBlobData(name, content, digestSigner);
    ManifestRecord record = makeRecord(std::move(data));
    record.startOffset = offset;
    record.endOffset = offset + length;
    record.firstChunk = i;
    record.lastChunk = i + 1;
    record.segmentId = i;
    collection.objects.push_back(record.data);
    dataRecords.push_back(std::move(record));
  }
  collection.dataCount = dataRecords.size();

  std::vector<ManifestRecord> current;
  uint64_t nextManifestId = 0;

  // Leaf manifests: direct pointers to application data.
  for (size_t start = 0; start < dataRecords.size(); start += options.dataPtrsPerManifest) {
    size_t end = std::min(dataRecords.size(), start + options.dataPtrsPerManifest);

    HashGroup group;
    group.data.ncId = dataNcId;
    if (options.naming == Naming::Segmented) {
      group.data.startSegmentId = dataRecords[start].segmentId;
    }
    uint64_t leafStart = dataRecords[start].startOffset;
    uint64_t leafEnd = dataRecords[end - 1].endOffset;
    if (options.includeSizes) {
      group.data.leafSize = leafEnd - leafStart;
    }
    if (options.includeDigests) {
      group.data.leafDigest = sha256(input.subspan(leafStart, leafEnd - leafStart));
    }

    for (size_t i = start; i < end; ++i) {
      Pointer ptr;
      ptr.hash = dataRecords[i].digest;
      if (options.includeSizes) {
        ptr.size = dataRecords[i].endOffset - dataRecords[i].startOffset;
      }
      group.pointers.push_back(ptr);
    }

    Node node;
    node.data.subtreeSize = leafEnd - leafStart;
    if (options.includeDigests) {
      node.data.subtreeDigest = sha256(input.subspan(leafStart, leafEnd - leafStart));
    }
    node.groups.push_back(std::move(group));

    uint64_t segmentId = nextManifestId++;
    Name name = manifestObjectName(options, segmentId);
    Data data = makeManifestData(name, node, digestSigner, options.encryption);
    ManifestRecord record = makeRecord(std::move(data));
    record.segmentId = segmentId;
    record.startOffset = leafStart;
    record.endOffset = leafEnd;
    record.firstChunk = dataRecords[start].firstChunk;
    record.lastChunk = dataRecords[end - 1].lastChunk;
    collection.objects.push_back(record.data);
    current.push_back(std::move(record));
    collection.manifestCount++;
  }

  // Interior manifests, bottom up, until a single top manifest remains.
  while (current.size() > 1) {
    std::vector<ManifestRecord> nextLevel;
    for (size_t start = 0; start < current.size(); start += options.manifestPtrsPerManifest) {
      size_t end = std::min(current.size(), start + options.manifestPtrsPerManifest);

      HashGroup group;
      group.data.ncId = manifestNcId;
      if (options.naming == Naming::Segmented) {
        group.data.startSegmentId = current[start].segmentId;
      }
      uint64_t startOffset = current[start].startOffset;
      uint64_t endOffset = current[end - 1].endOffset;
      if (options.includeSizes) {
        group.data.subtreeSize = endOffset - startOffset;
      }
      if (options.includeDigests) {
        group.data.subtreeDigest = sha256(input.subspan(startOffset, endOffset - startOffset));
      }

      for (size_t i = start; i < end; ++i) {
        Pointer ptr;
        ptr.hash = current[i].digest;
        if (options.includeSizes) {
          ptr.size = current[i].endOffset - current[i].startOffset;
        }
        group.pointers.push_back(ptr);
      }

      Node node;
      node.data.subtreeSize = endOffset - startOffset;
      if (options.includeDigests) {
        node.data.subtreeDigest = sha256(input.subspan(startOffset, endOffset - startOffset));
      }
      node.groups.push_back(std::move(group));

      uint64_t segmentId = nextManifestId++;
      Name name = manifestObjectName(options, segmentId);
      Data data = makeManifestData(name, node, digestSigner, options.encryption);
      ManifestRecord record = makeRecord(std::move(data));
      record.segmentId = segmentId;
      record.startOffset = startOffset;
      record.endOffset = endOffset;
      record.firstChunk = current[start].firstChunk;
      record.lastChunk = current[end - 1].lastChunk;
      collection.objects.push_back(record.data);
      nextLevel.push_back(std::move(record));
      collection.manifestCount++;
    }
    current = std::move(nextLevel);
  }

  const ManifestRecord& top = current.front();

  // Signed root manifest with name constructors and the collection digest.
  Manifest rootManifest;
  rootManifest.node.data.subtreeSize = dataSize;
  if (options.includeDigests) {
    rootManifest.node.data.subtreeDigest = sha256(input);
  }
  if (!options.locators.empty()) {
    rootManifest.node.data.locators = options.locators;
  }

  NameConstructor dataNc;
  dataNc.ncId = dataNcId;
  if (options.naming == Naming::Segmented) {
    dataNc.schema = Schema::Segmented;
    dataNc.prefix = options.dataPrefix;
    dataNc.suffixType = options.segmentType;
  }
  else {
    dataNc.schema = Schema::Prefix;
    dataNc.prefix = options.dataPrefix;
  }
  dataNc.locators = options.locators;
  rootManifest.node.data.ncDefs.push_back(dataNc);

  NameConstructor manifestNc;
  manifestNc.ncId = manifestNcId;
  if (options.naming == Naming::Segmented) {
    manifestNc.schema = Schema::Segmented;
    manifestNc.prefix = options.manifestPrefix;
    manifestNc.suffixType = options.segmentType;
  }
  else {
    manifestNc.schema = Schema::Prefix;
    manifestNc.prefix = options.manifestPrefix;
  }
  manifestNc.locators = options.locators;
  rootManifest.node.data.ncDefs.push_back(manifestNc);

  HashGroup rootGroup;
  rootGroup.data.ncId = manifestNcId;
  if (options.naming == Naming::Segmented) {
    rootGroup.data.startSegmentId = top.segmentId;
  }
  if (options.includeSizes) {
    rootGroup.data.subtreeSize = top.endOffset - top.startOffset;
  }
  if (options.includeDigests) {
    rootGroup.data.subtreeDigest = sha256(input.subspan(top.startOffset, top.endOffset - top.startOffset));
  }
  Pointer topPtr;
  topPtr.hash = top.digest;
  if (options.includeSizes) {
    topPtr.size = top.endOffset - top.startOffset;
  }
  rootGroup.pointers.push_back(topPtr);
  rootManifest.node.groups.push_back(std::move(rootGroup));

  uint64_t rootSegmentId = nextManifestId++;
  Name rootName;
  if (options.naming == Naming::Segmented) {
    rootName = appendSegment(options.manifestPrefix, options.segmentType, rootSegmentId);
  }
  else {
    rootName = options.manifestPrefix;
    rootName.append("root");
  }

  std::vector<uint8_t> rootPayload;
  if (options.encryption) {
    AeadCtx ctx;
    ctx.keyNum = options.encryption->keyNum;
    ctx.mode = options.encryption->mode;
    ctx.nonce = randomNonce();
    rootPayload = encodeEncryptedManifest(rootManifest.node, ctx,
                                          span<const uint8_t>(options.encryption->key.data(),
                                                              options.encryption->key.size()));
  }
  else {
    rootPayload = encodeManifest(rootManifest);
  }

  collection.root = makeFlicData(rootName, span<const uint8_t>(rootPayload.data(), rootPayload.size()), rootSigner);
  collection.rootName = rootName;
  collection.rootDigest = implicitDigest(collection.root);
  collection.objects.push_back(collection.root);

  return collection;
}

} // namespace ndn::flic
