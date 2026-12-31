#include "ndn-flic/builder.hpp"

#include <ndn-cxx/security/key-chain.hpp>

#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

using namespace ndn;
using namespace ndn::flic;
namespace fs = std::filesystem;

namespace {

void
usage()
{
  std::cerr <<
    "Usage: flic-put [options] <input> <store-dir>\n"
    "\n"
    "Options:\n"
    "  --chunk N              chunk size in bytes (default 4096)\n"
    "  --data-ptrs N          data pointers per leaf manifest (default 32)\n"
    "  --manifest-ptrs N      child pointers per interior manifest (default 32)\n"
    "  --data-prefix URI      application data prefix (default /flic/data)\n"
    "  --manifest-prefix URI  manifest prefix (default /flic/manifest)\n"
    "  --locator URI          forwarding hint (repeatable)\n"
    "  --naming MODE          segmented|prefix (default segmented)\n"
    "  --no-sizes             omit SizeAnnotation and size metadata\n"
    "  --no-digests           omit LeafDigest/SubtreeDigest metadata\n"
    "  --signer MODE          digest|default (default digest)\n"
    "  --key HEX              AES-256 key for manifest encryption\n"
    "  --key-num N            FLIC KeyNum (default 1)\n";
}

std::vector<uint8_t>
parseHex(const std::string& hex)
{
  if (hex.size() % 2 != 0) {
    NDN_THROW(Error("hex string has odd length"));
  }
  std::vector<uint8_t> out;
  out.reserve(hex.size() / 2);
  auto nibble = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    NDN_THROW(Error("invalid hex digit"));
  };
  for (size_t i = 0; i < hex.size(); i += 2) {
    out.push_back(static_cast<uint8_t>((nibble(hex[i]) << 4) | nibble(hex[i + 1])));
  }
  return out;
}

void
writeFile(const fs::path& path, span<const uint8_t> bytes)
{
  std::ofstream out(path, std::ios::binary);
  if (!out) {
    NDN_THROW(Error("cannot open " + path.string()));
  }
  out.write(reinterpret_cast<const char*>(bytes.data()), bytes.size());
}

} // namespace

int
main(int argc, char** argv)
{
  BuildOptions options;
  options.dataPrefix = Name("/flic/data");
  options.manifestPrefix = Name("/flic/manifest");
  std::string signerMode = "digest";
  std::vector<std::string> args;

  for (int i = 1; i < argc; ++i) {
    std::string arg = argv[i];
    auto next = [&]() -> std::string {
      if (i + 1 >= argc) {
        NDN_THROW(Error("missing value for " + arg));
      }
      return argv[++i];
    };
    if (arg == "--chunk") options.chunkSize = std::stoul(next());
    else if (arg == "--data-ptrs") options.dataPtrsPerManifest = std::stoul(next());
    else if (arg == "--manifest-ptrs") options.manifestPtrsPerManifest = std::stoul(next());
    else if (arg == "--data-prefix") options.dataPrefix = Name(next());
    else if (arg == "--manifest-prefix") options.manifestPrefix = Name(next());
    else if (arg == "--locator") options.locators.emplace_back(next());
    else if (arg == "--naming") {
      std::string mode = next();
      if (mode == "segmented") options.naming = Naming::Segmented;
      else if (mode == "prefix") options.naming = Naming::Prefix;
      else NDN_THROW(Error("unknown naming mode: " + mode));
    }
    else if (arg == "--no-sizes") options.includeSizes = false;
    else if (arg == "--no-digests") options.includeDigests = false;
    else if (arg == "--signer") signerMode = next();
    else if (arg == "--key") {
      if (!options.encryption) options.encryption = AeadOptions{};
      options.encryption->key = parseHex(next());
    }
    else if (arg == "--key-num") {
      if (!options.encryption) options.encryption = AeadOptions{};
      options.encryption->keyNum = std::stoull(next());
    }
    else if (arg == "--help" || arg == "-h") { usage(); return 0; }
    else if (arg.rfind("--", 0) == 0) { usage(); NDN_THROW(Error("unknown option: " + arg)); }
    else args.push_back(arg);
  }

  if (args.size() != 2) {
    usage();
    return 2;
  }

  try {
    std::ifstream inputFile(args[0], std::ios::binary);
    if (!inputFile) {
      std::cerr << "flic-put: cannot open " << args[0] << "\n";
      return 1;
    }
    std::vector<uint8_t> input((std::istreambuf_iterator<char>(inputFile)),
                               std::istreambuf_iterator<char>());

    std::unique_ptr<Signer> rootSigner;
    std::unique_ptr<security::KeyChain> keyChain;
    if (signerMode == "digest") {
      rootSigner = std::make_unique<DigestSha256Signer>();
    }
    else if (signerMode == "default") {
      keyChain = std::make_unique<security::KeyChain>();
      rootSigner = std::make_unique<KeyChainSigner>(*keyChain);
    }
    else {
      std::cerr << "flic-put: unknown signer mode: " << signerMode << "\n";
      return 2;
    }

    Collection collection = buildCollection(span<const uint8_t>(input.data(), input.size()),
                                            options, *rootSigner);

    fs::path dir = args[1];
    fs::create_directories(dir / "objects");

    std::vector<uint8_t> rootWire(collection.root.wireEncode().begin(), collection.root.wireEncode().end());
    writeFile(dir / "root.data", span<const uint8_t>(rootWire.data(), rootWire.size()));

    for (const auto& object : collection.objects) {
      Digest digest = implicitDigest(object);
      std::string name = flic::toHex(span<const uint8_t>(digest.data(), digest.size())) + ".data";
      auto wire = object.wireEncode();
      writeFile(dir / "objects" / name, span<const uint8_t>(wire.data(), wire.size()));
    }

    std::ofstream meta(dir / "store.json");
    meta << "{\n"
         << "  \"version\": 1,\n"
         << "  \"profile\": \"ndn-flic/1\",\n"
         << "  \"rootName\": \"" << collection.rootName.toUri() << "\",\n"
         << "  \"rootDigest\": \"" << flic::toHex(span<const uint8_t>(collection.rootDigest.data(),
                                                                    collection.rootDigest.size())) << "\",\n"
         << "  \"dataSize\": " << collection.dataSize << ",\n"
         << "  \"chunkSize\": " << options.chunkSize << ",\n"
         << "  \"naming\": \"" << (options.naming == Naming::Segmented ? "segmented" : "prefix") << "\",\n"
         << "  \"dataPrefix\": \"" << options.dataPrefix.toUri() << "\",\n"
         << "  \"manifestPrefix\": \"" << options.manifestPrefix.toUri() << "\",\n";
    if (!options.locators.empty()) {
      meta << "  \"locators\": [\n";
      for (size_t i = 0; i < options.locators.size(); ++i) {
        meta << "    \"" << options.locators[i].toUri() << "\""
             << (i + 1 < options.locators.size() ? "," : "") << "\n";
      }
      meta << "  ],\n";
    }
    meta << "  \"dataCount\": " << collection.dataCount << ",\n"
         << "  \"manifestCount\": " << collection.manifestCount;
    if (options.encryption) {
      meta << ",\n  \"encrypted\": true,\n"
           << "  \"keyNum\": " << options.encryption->keyNum << ",\n"
           << "  \"aeadMode\": " << static_cast<uint64_t>(options.encryption->mode);
    }
    meta << "\n}";

    std::cout << "root=" << collection.rootName.toUri() << "\n"
              << "digest=" << flic::toHex(span<const uint8_t>(collection.rootDigest.data(),
                                                        collection.rootDigest.size())) << "\n"
              << "data=" << collection.dataCount << " manifests=" << collection.manifestCount
              << " bytes=" << collection.dataSize << "\n";
  }
  catch (const std::exception& e) {
    std::cerr << "flic-put: " << e.what() << "\n";
    return 1;
  }
  return 0;
}
