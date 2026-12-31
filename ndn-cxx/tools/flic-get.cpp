#include "ndn-flic/consumer.hpp"
#include "ndn-flic/face-fetcher.hpp"

#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <string>

using namespace ndn;
using namespace ndn::flic;
namespace fs = std::filesystem;

namespace {

void
usage()
{
  std::cerr <<
    "Usage: flic-get [--no-verify] [--key HEX] [--key-num N] <store-dir> <output>\n"
    "       flic-get --ndn <root-uri> [--face-host H] [--face-port P] [options] <output>\n";
}

std::vector<uint8_t>
parseHex(const std::string& hex)
{
  if (hex.size() % 2 != 0) {
    NDN_THROW(Error("hex string has odd length"));
  }
  std::vector<uint8_t> out;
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

std::map<std::string, Data>
loadStore(const fs::path& dir)
{
  std::map<std::string, Data> store;
  for (const auto& entry : fs::directory_iterator(dir / "objects")) {
    if (!entry.is_regular_file() || entry.path().extension() != ".data") {
      continue;
    }
    std::ifstream in(entry.path(), std::ios::binary);
    std::vector<uint8_t> bytes((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    Data data = parseData(span<const uint8_t>(bytes.data(), bytes.size()));
    store[data.getFullName().toUri()] = std::move(data);
  }
  return store;
}

void
writeOutput(const std::string& path, span<const uint8_t> bytes)
{
  std::ofstream out(path, std::ios::binary);
  if (!out) {
    NDN_THROW(Error("cannot open output file"));
  }
  out.write(reinterpret_cast<const char*>(bytes.data()), bytes.size());
}

} // namespace

int
main(int argc, char** argv)
{
  bool verify = true;
  bool useHints = true;
  std::string keyHex;
  uint64_t keyNum = 1;
  std::string ndnRoot;
  std::string faceHost = "127.0.0.1";
  std::string facePort = "6363";
  std::vector<std::string> args;

  for (int i = 1; i < argc; ++i) {
    std::string arg = argv[i];
    auto next = [&]() -> std::string {
      if (i + 1 >= argc) {
        NDN_THROW(Error("missing value for " + arg));
      }
      return argv[++i];
    };
    if (arg == "--no-verify") verify = false;
    else if (arg == "--verify") verify = true;
    else if (arg == "--ignore-hints") useHints = false;
    else if (arg == "--key") keyHex = next();
    else if (arg == "--key-num") keyNum = std::stoull(next());
    else if (arg == "--ndn") ndnRoot = next();
    else if (arg == "--face-host") faceHost = next();
    else if (arg == "--face-port") facePort = next();
    else if (arg == "--help" || arg == "-h") { usage(); return 0; }
    else if (arg.rfind("--", 0) == 0) { usage(); NDN_THROW(Error("unknown option: " + arg)); }
    else args.push_back(arg);
  }

  try {
    FetchOptions options;
    options.verifyImplicitDigest = verify;
    options.verifyDigests = verify;
    options.verifySizes = verify;
    options.useForwardingHints = useHints;
    if (!keyHex.empty()) {
      options.aeadKeys[keyNum] = parseHex(keyHex);
    }

    if (!ndnRoot.empty()) {
      if (args.size() != 1) {
        usage();
        return 2;
      }
      FaceFetcher fetcher(faceHost, facePort);
      Data root = fetcher.fetch(Name(ndnRoot));
      Consumer consumer([&](const Interest& interest) {
        return fetcher.fetch(interest);
      }, options);
      auto output = consumer.fetch(root);
      writeOutput(args[0], span<const uint8_t>(output.data(), output.size()));
      std::cout << "objects=" << consumer.stats().objects
                << " manifests=" << consumer.stats().manifests
                << " bytes=" << consumer.stats().bytes << "\n";
      return 0;
    }

    if (args.size() != 2) {
      usage();
      return 2;
    }
    fs::path dir = args[0];
    std::ifstream rootFile(dir / "root.data", std::ios::binary);
    if (!rootFile) {
      NDN_THROW(Error("cannot open root.data"));
    }
    std::vector<uint8_t> rootBytes((std::istreambuf_iterator<char>(rootFile)),
                                   std::istreambuf_iterator<char>());
    Data root = parseData(span<const uint8_t>(rootBytes.data(), rootBytes.size()));

    auto store = loadStore(dir);
    Consumer consumer([&](const Interest& interest) {
      auto it = store.find(interest.getName().toUri());
      if (it == store.end()) {
        NDN_THROW(Error("object not found: " + interest.getName().toUri()));
      }
      return it->second;
    }, options);

    auto output = consumer.fetch(root);
    writeOutput(args[1], span<const uint8_t>(output.data(), output.size()));
    std::cout << "objects=" << consumer.stats().objects
              << " manifests=" << consumer.stats().manifests
              << " bytes=" << consumer.stats().bytes << "\n";
  }
  catch (const std::exception& e) {
    std::cerr << "flic-get: " << e.what() << "\n";
    return 1;
  }
  return 0;
}
