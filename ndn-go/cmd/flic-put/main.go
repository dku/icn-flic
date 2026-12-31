package main

import (
	"encoding/hex"
	"flag"
	"fmt"
	"os"

	flic "github.com/dku/icn-flic/ndn-go"
	enc "github.com/named-data/ndnd/std/encoding"
)

type multiFlag []string

func (m *multiFlag) String() string { return fmt.Sprint([]string(*m)) }
func (m *multiFlag) Set(v string) error {
	*m = append(*m, v)
	return nil
}

func mustName(s string) enc.Name {
	n, err := enc.NameFromStr(s)
	if err != nil {
		fmt.Fprintf(os.Stderr, "flic-put: bad name %q: %v\n", s, err)
		os.Exit(2)
	}
	return n
}

func main() {
	chunk := flag.Int("chunk", 4096, "chunk size in bytes")
	dataPtrs := flag.Int("data-ptrs", 32, "data pointers per leaf manifest")
	manifestPtrs := flag.Int("manifest-ptrs", 32, "child pointers per interior manifest")
	dataPrefix := flag.String("data-prefix", "/flic/data", "application data prefix")
	manifestPrefix := flag.String("manifest-prefix", "/flic/manifest", "manifest prefix")
	naming := flag.String("naming", "segmented", "segmented|prefix")
	sizes := flag.Bool("sizes", true, "include sizes")
	digests := flag.Bool("digests", true, "include digests")
	signerMode := flag.String("signer", "digest", "digest|none")
	keyHex := flag.String("key", "", "AES-256 key for manifest encryption (hex)")
	keyNum := flag.Uint64("key-num", 1, "FLIC KeyNum")
	var locators multiFlag
	flag.Var(&locators, "locator", "forwarding hint (repeatable)")
	flag.Parse()

	if flag.NArg() != 2 {
		fmt.Fprintf(os.Stderr, "Usage: flic-put [options] <input> <store-dir>\n")
		flag.PrintDefaults()
		os.Exit(2)
	}

	input, err := os.ReadFile(flag.Arg(0))
	if err != nil {
		fmt.Fprintf(os.Stderr, "flic-put: %v\n", err)
		os.Exit(1)
	}

	opts := flic.BuildOptions{
		ChunkSize:               *chunk,
		DataPtrsPerManifest:     *dataPtrs,
		ManifestPtrsPerManifest: *manifestPtrs,
		DataPrefix:              mustName(*dataPrefix),
		ManifestPrefix:          mustName(*manifestPrefix),
		SegmentType:             0x32,
		IncludeSizes:            *sizes,
		IncludeDigests:          *digests,
	}
	switch *naming {
	case "segmented":
		opts.Naming = flic.NamingSegmented
	case "prefix":
		opts.Naming = flic.NamingPrefix
	default:
		fmt.Fprintf(os.Stderr, "flic-put: unknown naming mode %q\n", *naming)
		os.Exit(2)
	}
	for _, locator := range locators {
		opts.Locators = append(opts.Locators, mustName(locator))
	}
	if *keyHex != "" {
		key, err := hex.DecodeString(*keyHex)
		if err != nil {
			fmt.Fprintf(os.Stderr, "flic-put: bad key: %v\n", err)
			os.Exit(2)
		}
		opts.Encryption = &flic.AeadOptions{KeyNum: *keyNum, Key: key, Mode: flic.AeadAES256GCM}
	}
	if *signerMode != "digest" && *signerMode != "none" {
		fmt.Fprintf(os.Stderr, "flic-put: unknown signer mode %q\n", *signerMode)
		os.Exit(2)
	}

	coll, err := flic.Build(input, opts, nil)
	if err != nil {
		fmt.Fprintf(os.Stderr, "flic-put: %v\n", err)
		os.Exit(1)
	}
	if err := flic.SaveStore(flag.Arg(1), coll, opts); err != nil {
		fmt.Fprintf(os.Stderr, "flic-put: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("root=%s\ndigest=%s\ndata=%d manifests=%d bytes=%d\n",
		coll.RootName.String(), hex.EncodeToString(coll.RootDigest[:]),
		coll.DataCount, coll.ManifestCount, coll.DataSize)
}
