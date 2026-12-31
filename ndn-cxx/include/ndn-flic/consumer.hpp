#pragma once

#include "ndn-flic/codec.hpp"

#include <functional>
#include <map>
#include <memory>

namespace ndn::flic {

using Fetcher = std::function<Data(const Interest&)>;

struct FetchOptions
{
  bool verifyImplicitDigest = true;
  bool verifyDigests = true;
  bool verifySizes = true;
  bool useForwardingHints = true; ///< set ForwardingHint from FLIC locators
  size_t maxObjects = 1'000'000;
  size_t maxDepth = 128;
  std::function<void(const Data& root)> validateRoot;
  std::map<uint64_t, std::vector<uint8_t>> aeadKeys; ///< KeyNum -> key
};

struct FetchStats
{
  size_t objects = 0;
  size_t manifests = 0;
  uint64_t bytes = 0;
};

class Consumer
{
public:
  explicit
  Consumer(Fetcher fetcher, FetchOptions options = {});

  ~Consumer();

  /// Fetch and reconstruct the collection named by @p root.
  std::vector<uint8_t>
  fetch(const Data& root);

  const FetchStats&
  stats() const;

private:
  struct Impl;
  std::unique_ptr<Impl> m_impl;
};

} // namespace ndn::flic
