#pragma once

#include "ndn-flic/codec.hpp"

#include <ndn-cxx/face.hpp>

#include <chrono>

namespace ndn::flic {

/// Synchronous FLIC Fetcher backed by an ndn-cxx Face.
class FaceFetcher
{
public:
  explicit
  FaceFetcher(const std::string& host = "127.0.0.1", const std::string& port = "6363",
              std::chrono::milliseconds timeout = std::chrono::seconds(5));

  Data
  fetch(const Name& name);

  Data
  fetch(const Interest& interest);

  Face&
  face()
  {
    return m_face;
  }

private:
  Face m_face;
  std::chrono::milliseconds m_timeout;
};

} // namespace ndn::flic
