#include "ndn-flic/consumer.hpp"

#include <ndn-cxx/util/sha256.hpp>

#include <algorithm>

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

Digest
sha256(const std::vector<uint8_t>& bytes)
{
  return sha256(span<const uint8_t>(bytes.data(), bytes.size()));
}

} // namespace

struct Consumer::Impl
{
  Fetcher fetcher;
  FetchOptions options;
  FetchStats stats;
  size_t depth = 0;
  std::map<Digest, Data> objectCache;
  std::map<Digest, std::vector<uint8_t>> subtreeCache;

  std::vector<Name>
  resolveLocators(const NameConstructor& nc, const HashGroup& group, const NodeData& nodeData) const
  {
    if (!nc.locators.empty()) {
      return nc.locators;
    }
    if (!group.data.locators.empty()) {
      return group.data.locators;
    }
    return nodeData.locators;
  }

  Interest
  makeInterest(const NameConstructor& nc, const Pointer& ptr, const HashGroup& group,
               const NodeData& nodeData, uint64_t offset)
  {
    Name name;
    if (ptr.link) {
      name = *ptr.link;
    }
    else {
      switch (nc.schema) {
        case Schema::Hash:
          break;
        case Schema::Prefix:
          name = nc.prefix;
          break;
        case Schema::Segmented: {
          uint64_t segment;
          if (ptr.segmentId) {
            segment = *ptr.segmentId;
          }
          else if (group.data.startSegmentId) {
            segment = *group.data.startSegmentId + offset;
          }
          else {
            NDN_THROW(Error("segmented FLIC pointer without segment ID"));
          }
          name = nc.prefix;
          auto encoded = encodeInteger(segment);
          name.append(nc.suffixType, span<const uint8_t>(encoded.data(), encoded.size()));
          break;
        }
      }
    }

    name.appendImplicitSha256Digest(ptr.hash);
    Interest interest(name);
    interest.setCanBePrefix(false);
    interest.setMustBeFresh(false);
    auto locators = resolveLocators(nc, group, nodeData);
    if (options.useForwardingHints && !locators.empty()) {
      interest.setForwardingHint(std::move(locators));
    }
    return interest;
  }

  void
  checkDigest(const Data& data, const Digest& expected)
  {
    if (!options.verifyImplicitDigest) {
      return;
    }
    if (implicitDigest(data) != expected) {
      NDN_THROW(Error("FLIC object implicit digest mismatch"));
    }
  }

  void
  processManifest(const Data& data, std::map<uint64_t, NameConstructor> inherited,
                  std::vector<uint8_t>& out)
  {
    if (depth++ > options.maxDepth) {
      NDN_THROW(Error("FLIC manifest tree is too deep"));
    }

    Manifest manifest = decodeManifest(span<const uint8_t>(data.getContent().value_begin(),
                                                           data.getContent().value_size()));
    if (!manifest.encryptedNode) {
      // merge this node's name constructors for its children
      for (const auto& nc : manifest.node.data.ncDefs) {
        inherited[nc.ncId] = nc;
      }
    }
    else {
      auto it = options.aeadKeys.find(std::get<AeadCtx>(manifest.securityCtx->algorithm).keyNum);
      if (it == options.aeadKeys.end()) {
        NDN_THROW(Error("encrypted FLIC manifest without a matching key"));
      }
      Manifest decrypted = decodeEncryptedManifest(span<const uint8_t>(data.getContent().value_begin(),
                                                                      data.getContent().value_size()),
                                                   span<const uint8_t>(it->second.data(),
                                                                       it->second.size()));
      manifest = std::move(decrypted);
      for (const auto& nc : manifest.node.data.ncDefs) {
        inherited[nc.ncId] = nc;
      }
    }

    const Node& node = manifest.node;
    size_t nodeBegin = out.size();

    for (const auto& group : node.groups) {
      size_t groupBegin = out.size();

      uint64_t ncId = group.data.ncId.value_or(0);
      NameConstructor nc;
      auto ncIt = inherited.find(ncId);
      if (ncIt != inherited.end()) {
        nc = ncIt->second;
      }
      else if (ncId == 0) {
        nc.schema = Schema::Hash;
        nc.ncId = 0;
      }
      else {
        NDN_THROW(Error("unknown FLIC Name Constructor ID"));
      }

      for (size_t i = 0; i < group.pointers.size(); ++i) {
        const Pointer& ptr = group.pointers[i];

        auto subtreeIt = subtreeCache.find(ptr.hash);
        if (subtreeIt != subtreeCache.end()) {
          if (options.verifySizes && ptr.size && subtreeIt->second.size() != *ptr.size) {
            NDN_THROW(Error("FLIC subtree size mismatch"));
          }
          out.insert(out.end(), subtreeIt->second.begin(), subtreeIt->second.end());
          continue;
        }

        Data child;
        auto objectIt = objectCache.find(ptr.hash);
        if (objectIt != objectCache.end()) {
          child = objectIt->second;
        }
        else {
          Interest interest = makeInterest(nc, ptr, group, node.data, i);
          child = fetcher(interest);
          stats.objects++;
          if (stats.objects > options.maxObjects) {
            NDN_THROW(Error("FLIC fetch exceeded the object limit"));
          }
          checkDigest(child, ptr.hash);
          objectCache.emplace(ptr.hash, child);
        }

        if (isManifest(child)) {
          stats.manifests++;
          std::vector<uint8_t> subtree;
          processManifest(child, inherited, subtree);
          if (options.verifySizes && ptr.size && subtree.size() != *ptr.size) {
            NDN_THROW(Error("FLIC subtree size mismatch"));
          }
          out.insert(out.end(), subtree.begin(), subtree.end());
          subtreeCache.emplace(ptr.hash, std::move(subtree));
        }
        else {
          auto content = child.getContent();
          if (options.verifySizes && ptr.size && content.value_size() != *ptr.size) {
            NDN_THROW(Error("FLIC data size mismatch"));
          }
          out.insert(out.end(), content.value_begin(), content.value_end());
        }
      }

      if (options.verifyDigests && group.data.leafDigest) {
        Digest actual = sha256(span<const uint8_t>(out.data() + groupBegin, out.size() - groupBegin));
        if (actual != *group.data.leafDigest) {
          NDN_THROW(Error("FLIC LeafDigest mismatch"));
        }
      }
      if (options.verifyDigests && group.data.subtreeDigest) {
        Digest actual = sha256(span<const uint8_t>(out.data() + groupBegin, out.size() - groupBegin));
        if (actual != *group.data.subtreeDigest) {
          NDN_THROW(Error("FLIC Group SubtreeDigest mismatch"));
        }
      }
    }

    if (options.verifyDigests && node.data.subtreeDigest) {
      Digest actual = sha256(span<const uint8_t>(out.data() + nodeBegin, out.size() - nodeBegin));
      if (actual != *node.data.subtreeDigest) {
        NDN_THROW(Error("FLIC Node SubtreeDigest mismatch"));
      }
    }

    --depth;
  }

  std::vector<uint8_t>
  fetch(const Data& root)
  {
    if (!isManifest(root)) {
      NDN_THROW(Error("FLIC root does not have ContentType 1024"));
    }
    if (options.validateRoot) {
      options.validateRoot(root);
    }
    std::vector<uint8_t> out;
    std::map<uint64_t, NameConstructor> inherited;
    processManifest(root, std::move(inherited), out);
    stats.bytes = out.size();
    return out;
  }
};

Consumer::Consumer(Fetcher fetcher, FetchOptions options)
  : m_impl(std::make_unique<Impl>())
{
  m_impl->fetcher = std::move(fetcher);
  m_impl->options = std::move(options);
}

Consumer::~Consumer() = default;

std::vector<uint8_t>
Consumer::fetch(const Data& root)
{
  return m_impl->fetch(root);
}

const FetchStats&
Consumer::stats() const
{
  return m_impl->stats;
}

} // namespace ndn::flic
