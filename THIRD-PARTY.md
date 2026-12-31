# Third-party components

This repository contains original code. It uses the following upstream
projects without copying their source:

| Component | License | Use |
|---|---|---|
| [ndn-cxx](https://github.com/named-data/ndn-cxx) | LGPL-3.0 | The C++ library and tools link dynamically against ndn-cxx. |
| [NDNd](https://github.com/named-data/ndnd) | MIT | The Go module imports NDNd packages. |
| [icn-clj](https://github.com/dku/icn-clj) | MIT | The Clojure module depends on icn-clj (TLV helpers). |

Distributions of compiled C++ binaries that include ndn-cxx must comply with
the LGPL-3.0, including the relinking requirement. Source distributions of this
repository do not contain ndn-cxx code.
