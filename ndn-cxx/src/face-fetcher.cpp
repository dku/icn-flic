#include "ndn-flic/face-fetcher.hpp"

#include <ndn-cxx/lp/nack.hpp>

#include <iostream>
#include <optional>

namespace ndn::flic {

FaceFetcher::FaceFetcher(const std::string& host, const std::string& port,
                         std::chrono::milliseconds timeout)
  : m_face(host, port)
  , m_timeout(timeout)
{
}

Data
FaceFetcher::fetch(const Name& name)
{
  Interest interest(name);
  interest.setCanBePrefix(false);
  interest.setMustBeFresh(false);
  return fetch(interest);
}

Data
FaceFetcher::fetch(const Interest& interest)
{
  std::optional<Data> result;
  std::string error;
  bool done = false;

  m_face.expressInterest(interest,
    [&](const Interest&, const Data& data) {
      result = data;
      done = true;
    },
    [&](const Interest&, const lp::Nack& nack) {
      error = "Interest nacked (reason " + std::to_string(static_cast<unsigned>(nack.getReason())) + ")";
      done = true;
    },
    [&](const Interest&) {
      error = "Interest timed out: " + interest.getName().toUri();
      done = true;
    });

  auto deadline = std::chrono::steady_clock::now() + m_timeout;
  while (!done && std::chrono::steady_clock::now() < deadline) {
    m_face.processEvents(ndn::time::milliseconds(100));
  }
  if (!result) {
    NDN_THROW(Error(error.empty() ? "Interest timed out" : error));
  }
  return *result;
}

} // namespace ndn::flic
