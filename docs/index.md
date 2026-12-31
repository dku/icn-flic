# ICN-FLIC documentation

ICN-FLIC is a reference implementation of File-Like ICN Collections
(draft-irtf-icnrg-flic-07) for three NDN stacks: ndn-cxx (C++), NDNd (Go),
and icn-clj (Clojure). With identical options the three implementations
produce byte-identical object stores and can fetch, verify, decrypt, and
reconstruct each other's collections locally and over a live forwarder.

* [Implementation report](implementation-report.md)
* [NDN-FLIC/1 wire profile](../PROFILE.md)
* [User guide](../README.md)
* [Repository](https://github.com/dku/icn-flic)
