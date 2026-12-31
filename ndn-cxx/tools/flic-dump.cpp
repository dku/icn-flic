#include "ndn-flic/codec.hpp"

#include <fstream>
#include <iostream>
#include <vector>

using namespace ndn;
using namespace ndn::flic;

namespace {

const char*
schemaName(Schema schema)
{
  switch (schema) {
    case Schema::Hash: return "hash";
    case Schema::Prefix: return "prefix";
    case Schema::Segmented: return "segmented";
  }
  return "?";
}

void
dumpManifest(const Manifest& manifest)
{
  if (manifest.securityCtx) {
    if (auto aead = std::get_if<AeadCtx>(&manifest.securityCtx->algorithm)) {
      std::cout << "  security: AEAD keyNum=" << aead->keyNum
                << " mode=" << static_cast<uint64_t>(aead->mode)
                << " nonce=" << flic::toHex(span<const uint8_t>(aead->nonce.data(), aead->nonce.size()))
                << "\n";
    }
    else {
      std::cout << "  security: RSA-OAEP\n";
    }
  }
  if (manifest.encryptedNode) {
    std::cout << "  encryptedNode: " << manifest.encryptedNode->size() << " bytes\n";
    if (manifest.authTag) {
      std::cout << "  authTag: " << manifest.authTag->size() << " bytes\n";
    }
    return;
  }

  const Node& node = manifest.node;
  std::cout << "  node: subtreeSize=" << (node.data.subtreeSize ? std::to_string(*node.data.subtreeSize) : "-");
  if (node.data.subtreeDigest) {
    std::cout << " subtreeDigest=" << flic::toHex(span<const uint8_t>(node.data.subtreeDigest->data(), 32));
  }
  std::cout << " groups=" << node.groups.size() << "\n";

  for (const auto& locator : node.data.locators) {
    std::cout << "  locator: " << locator.toUri() << "\n";
  }
  for (const auto& nc : node.data.ncDefs) {
    std::cout << "  ncdef: id=" << nc.ncId << " schema=" << schemaName(nc.schema);
    if (!nc.prefix.empty()) {
      std::cout << " prefix=" << nc.prefix.toUri();
    }
    if (nc.schema == Schema::Segmented) {
      std::cout << " suffixType=0x" << std::hex << nc.suffixType << std::dec;
    }
    std::cout << " locators=" << nc.locators.size() << "\n";
  }

  for (size_t gi = 0; gi < node.groups.size(); ++gi) {
    const auto& group = node.groups[gi];
    std::cout << "  group[" << gi << "]: ncId=" << (group.data.ncId ? std::to_string(*group.data.ncId) : "0");
    if (group.data.startSegmentId) {
      std::cout << " startSegmentId=" << *group.data.startSegmentId;
    }
    if (group.data.leafSize) {
      std::cout << " leafSize=" << *group.data.leafSize;
    }
    if (group.data.subtreeSize) {
      std::cout << " subtreeSize=" << *group.data.subtreeSize;
    }
    std::cout << " pointers=" << group.pointers.size() << "\n";
    for (size_t pi = 0; pi < group.pointers.size(); ++pi) {
      const auto& ptr = group.pointers[pi];
      std::cout << "    ptr[" << pi << "] " << flic::toHex(span<const uint8_t>(ptr.hash.data(), 32));
      if (ptr.size) {
        std::cout << " size=" << *ptr.size;
      }
      if (ptr.segmentId) {
        std::cout << " seg=" << *ptr.segmentId;
      }
      if (ptr.link) {
        std::cout << " link=" << ptr.link->toUri();
      }
      std::cout << "\n";
    }
  }
}

} // namespace

int
main(int argc, char** argv)
{
  if (argc != 2) {
    std::cerr << "Usage: flic-dump <data-file>\n";
    return 2;
  }
  try {
    std::ifstream in(argv[1], std::ios::binary);
    if (!in) {
      NDN_THROW(Error("cannot open input file"));
    }
    std::vector<uint8_t> bytes((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    Data data = parseData(span<const uint8_t>(bytes.data(), bytes.size()));
    std::cout << "name: " << data.getName().toUri() << "\n"
              << "fullName: " << data.getFullName().toUri() << "\n"
              << "contentType: " << data.getContentType() << "\n"
              << "contentSize: " << data.getContent().value_size() << "\n";
    if (!isManifest(data)) {
      std::cout << "not a FLIC manifest\n";
      return 0;
    }
    Manifest manifest = decodeManifest(span<const uint8_t>(data.getContent().value_begin(),
                                                           data.getContent().value_size()));
    dumpManifest(manifest);
  }
  catch (const std::exception& e) {
    std::cerr << "flic-dump: " << e.what() << "\n";
    return 1;
  }
  return 0;
}
