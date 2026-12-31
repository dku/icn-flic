#pragma once

#include "ndn-flic/codec.hpp"

#include <optional>

namespace ndn::flic {

enum class Naming {
  Segmented,
  Prefix,
};

struct AeadOptions
{
  uint64_t keyNum = 1;
  std::vector<uint8_t> key; ///< 16 or 32 bytes, matching the mode
  AeadMode mode = AeadMode::Aes256Gcm;
};

struct BuildOptions
{
  Naming naming = Naming::Segmented;
  size_t chunkSize = 4096;
  size_t dataPtrsPerManifest = 32;
  size_t manifestPtrsPerManifest = 32;
  Name dataPrefix;
  Name manifestPrefix;
  uint32_t segmentType = 0x32; ///< NDN Segment name component
  std::vector<Name> locators;  ///< ForwardingHint names
  bool includeSizes = true;
  bool includeDigests = true;
  std::optional<AeadOptions> encryption; ///< encrypt every manifest node
};

struct Collection
{
  Data root;
  std::vector<Data> objects; ///< data objects, manifest nodes, then root
  uint64_t dataSize = 0;
  Digest rootDigest{};
  Name rootName;
  size_t manifestCount = 0;
  size_t dataCount = 0;
};

Collection
buildCollection(span<const uint8_t> input, const BuildOptions& options, Signer& rootSigner);

} // namespace ndn::flic
