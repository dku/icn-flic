#include "ndn-flic/builder.hpp"
#include "ndn-flic/consumer.hpp"
#include "ndn-flic/codec.hpp"

#include <cstdio>
#include <cstdlib>
#include <map>
#include <string>
#include <vector>

using namespace ndn;
using namespace ndn::flic;

namespace {

int failures = 0;

#define CHECK(cond) do { \
  if (!(cond)) { \
    std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
    ++failures; \
  } \
} while (0)

std::vector<uint8_t>
makeData(size_t size)
{
  std::vector<uint8_t> data(size);
  uint32_t state = 0x12345678;
  for (auto& byte : data) {
    state = state * 1664525u + 1013904223u;
    byte = static_cast<uint8_t>(state >> 24);
  }
  return data;
}

std::map<std::string, Data>
makeStore(const Collection& collection)
{
  std::map<std::string, Data> store;
  for (const auto& object : collection.objects) {
    store[object.getFullName().toUri()] = object;
  }
  return store;
}

void
testRoundTrip()
{
  auto input = makeData(100'000);

  BuildOptions options;
  options.chunkSize = 1000;
  options.dataPtrsPerManifest = 8;
  options.manifestPtrsPerManifest = 4;
  options.dataPrefix = Name("/test/data");
  options.manifestPrefix = Name("/test/mfst");
  options.locators = {Name("/locator/a"), Name("/locator/b")};

  DigestSha256Signer signer;
  Collection collection = buildCollection(span<const uint8_t>(input.data(), input.size()), options, signer);

  CHECK(collection.dataCount == 100);
  CHECK(collection.manifestCount > 1);
  CHECK(collection.rootName.toUri().find("/test/mfst/seg=") == 0);

  auto store = makeStore(collection);
  int fetches = 0;
  FetchOptions fetchOptions;
  fetchOptions.validateRoot = [](const Data&) {};
  Consumer consumer([&](const Interest& interest) {
    auto it = store.find(interest.getName().toUri());
    if (it == store.end()) {
      NDN_THROW(Error("object not found: " + interest.getName().toUri()));
    }
    ++fetches;
    return it->second;
  }, fetchOptions);

  auto output = consumer.fetch(collection.root);
  CHECK(output == input);
  CHECK(consumer.stats().bytes == input.size());
  CHECK(fetches > 0);

  // Re-encode the root manifest payload and check it is stable.
  auto payload = encodeManifest(decodeManifest(span<const uint8_t>(collection.root.getContent().value_begin(),
                                                                  collection.root.getContent().value_size())));
  CHECK(payload.size() == collection.root.getContent().value_size());
}

void
testCodecRoundTrip()
{
  Manifest manifest;
  manifest.node.data.subtreeSize = 1234;
  manifest.node.data.subtreeDigest = toDigest(span<const uint8_t>(std::vector<uint8_t>(32, 0xAB).data(), 32));
  manifest.node.data.locators = {Name("/hint/one")};

  NameConstructor nc;
  nc.ncId = 7;
  nc.schema = Schema::Segmented;
  nc.prefix = Name("/test/prefix");
  nc.suffixType = 0x32;
  nc.locators = {Name("/hint/two")};
  manifest.node.data.ncDefs.push_back(nc);

  HashGroup group;
  group.data.ncId = 7;
  group.data.startSegmentId = 42;
  group.data.leafSize = 100;
  group.data.leafDigest = toDigest(span<const uint8_t>(std::vector<uint8_t>(32, 0xCD).data(), 32));

  Pointer ptr;
  ptr.hash = toDigest(span<const uint8_t>(std::vector<uint8_t>(32, 0x01).data(), 32));
  ptr.size = 100;
  ptr.segmentId = 42;
  ptr.link = Name("/test/link");
  group.pointers.push_back(ptr);
  manifest.node.groups.push_back(group);

  auto encoded = encodeManifest(manifest);
  Manifest decoded = decodeManifest(span<const uint8_t>(encoded.data(), encoded.size()));
  CHECK(decoded.node.data.subtreeSize == 1234);
  CHECK(decoded.node.data.ncDefs.size() == 1);
  CHECK(decoded.node.data.ncDefs[0].schema == Schema::Segmented);
  CHECK(decoded.node.data.ncDefs[0].prefix == Name("/test/prefix"));
  CHECK(decoded.node.groups.size() == 1);
  CHECK(decoded.node.groups[0].data.startSegmentId == 42);
  CHECK(decoded.node.groups[0].pointers.size() == 1);
  CHECK(decoded.node.groups[0].pointers[0].size == 100);
  CHECK(decoded.node.groups[0].pointers[0].segmentId == 42);
  CHECK(decoded.node.groups[0].pointers[0].link == Name("/test/link"));
  CHECK(decoded.node.groups[0].pointers[0].hash == ptr.hash);
}

void
testPrefixNaming()
{
  auto input = makeData(10'000);
  BuildOptions options;
  options.naming = Naming::Prefix;
  options.chunkSize = 512;
  options.dataPtrsPerManifest = 4;
  options.manifestPtrsPerManifest = 4;
  options.dataPrefix = Name("/test/prefix/data");
  options.manifestPrefix = Name("/test/prefix/mfst");

  DigestSha256Signer signer;
  Collection collection = buildCollection(span<const uint8_t>(input.data(), input.size()), options, signer);

  auto store = makeStore(collection);
  Consumer consumer([&](const Interest& interest) {
    auto it = store.find(interest.getName().toUri());
    if (it == store.end()) {
      NDN_THROW(Error("object not found: " + interest.getName().toUri()));
    }
    return it->second;
  });
  auto output = consumer.fetch(collection.root);
  CHECK(output == input);
}

void
testEncryption()
{
  auto input = makeData(20'000);
  std::vector<uint8_t> key(32);
  for (size_t i = 0; i < key.size(); ++i) {
    key[i] = static_cast<uint8_t>(0xA0 + i);
  }

  BuildOptions options;
  options.chunkSize = 1000;
  options.dataPtrsPerManifest = 4;
  options.manifestPtrsPerManifest = 4;
  options.dataPrefix = Name("/enc/data");
  options.manifestPrefix = Name("/enc/mfst");
  options.encryption = AeadOptions{7, key, AeadMode::Aes256Gcm};

  DigestSha256Signer signer;
  Collection collection = buildCollection(span<const uint8_t>(input.data(), input.size()), options, signer);

  auto store = makeStore(collection);
  int fetches = 0;
  FetchOptions fetchOptions;
  fetchOptions.aeadKeys[7] = key;
  Consumer consumer([&](const Interest& interest) {
    auto it = store.find(interest.getName().toUri());
    if (it == store.end()) {
      NDN_THROW(Error("object not found: " + interest.getName().toUri()));
    }
    ++fetches;
    return it->second;
  }, fetchOptions);

  auto output = consumer.fetch(collection.root);
  CHECK(output == input);
  CHECK(fetches > 0);

  // A wrong key must fail authentication.
  FetchOptions badOptions;
  badOptions.aeadKeys[7] = std::vector<uint8_t>(32, 0x00);
  Consumer badConsumer([&](const Interest& interest) {
    return store.at(interest.getName().toUri());
  }, badOptions);
  bool threw = false;
  try {
    badConsumer.fetch(collection.root);
  }
  catch (const Error&) {
    threw = true;
  }
  CHECK(threw);
}

void
testDigestMismatch()
{
  auto input = makeData(4000);
  BuildOptions options;
  options.chunkSize = 500;
  options.dataPtrsPerManifest = 4;
  options.manifestPtrsPerManifest = 2;
  options.dataPrefix = Name("/tamper/data");
  options.manifestPrefix = Name("/tamper/mfst");

  DigestSha256Signer signer;
  Collection collection = buildCollection(span<const uint8_t>(input.data(), input.size()), options, signer);
  auto store = makeStore(collection);

  std::string tamperedText = "tampered";
  bool replaced = false;
  for (const auto& object : collection.objects) {
    if (isManifest(object)) {
      continue;
    }
    Data tampered = makeBlobData(object.getName(),
                                 span<const uint8_t>(reinterpret_cast<const uint8_t*>(tamperedText.data()),
                                                     tamperedText.size()),
                                 signer);
    store[object.getFullName().toUri()] = tampered;
    replaced = true;
    break;
  }
  CHECK(replaced);

  Consumer consumer([&](const Interest& interest) {
    auto it = store.find(interest.getName().toUri());
    if (it == store.end()) {
      NDN_THROW(Error("object not found: " + interest.getName().toUri()));
    }
    return it->second;
  });
  bool threw = false;
  try {
    consumer.fetch(collection.root);
  }
  catch (const Error& e) {
    threw = std::string(e.what()).find("digest") != std::string::npos;
  }
  CHECK(threw);
}

} // namespace

int
main()
{
  testCodecRoundTrip();
  testRoundTrip();
  testPrefixNaming();
  testEncryption();
  testDigestMismatch();
  if (failures == 0) {
    std::printf("FLIC C++ tests passed\n");
  }
  return failures == 0 ? 0 : 1;
}
