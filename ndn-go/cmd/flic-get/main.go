package main

import (
	"encoding/hex"
	"flag"
	"fmt"
	"os"

	flic "github.com/dku/icn-flic/ndn-go"
	enc "github.com/named-data/ndnd/std/encoding"
)

func main() {
	verify := flag.Bool("verify", true, "verify digests and sizes")
	keyHex := flag.String("key", "", "AES-256 key for encrypted manifests (hex)")
	keyNum := flag.Uint64("key-num", 0, "FLIC KeyNum (default: store metadata or 1)")
	ndnRoot := flag.String("ndn", "", "fetch this root name over NDN instead of a local store")
	faceURI := flag.String("face", "", "forwarder face for -ndn: unix:///path or tcp://host:port")
	flag.Parse()
	if flag.NArg() != 2 {
		fmt.Fprintf(os.Stderr, "Usage: flic-get [--verify=false] [--key HEX] <store-dir> <output>\n")
		fmt.Fprintf(os.Stderr, "       flic-get -ndn /prefix/root [--face URI] [--key HEX] <ignored> <output>\n")
		os.Exit(2)
	}

	opts := flic.FetchOptions{
		VerifyImplicitDigest: *verify,
		VerifyDigests:        *verify,
		VerifySizes:          *verify,
	}

	var out []byte
	var stats flic.FetchStats

	if *ndnRoot != "" {
		app, err := flic.NewEngineForFace(*faceURI)
		if err != nil {
			fmt.Fprintf(os.Stderr, "flic-get: %v\n", err)
			os.Exit(1)
		}
		if err := app.Start(); err != nil {
			fmt.Fprintf(os.Stderr, "flic-get: %v\n", err)
			os.Exit(1)
		}
		defer app.Stop()

		rootName, err := enc.NameFromStr(*ndnRoot)
		if err != nil {
			fmt.Fprintf(os.Stderr, "flic-get: bad root name: %v\n", err)
			os.Exit(2)
		}
		fetcher := flic.NewEngineFetcher(app)
		rootWire, err := fetcher.Fetch(rootName)
		if err != nil {
			fmt.Fprintf(os.Stderr, "flic-get: %v\n", err)
			os.Exit(1)
		}
		if *keyHex != "" {
			key, err := hex.DecodeString(*keyHex)
			if err != nil {
				fmt.Fprintf(os.Stderr, "flic-get: bad key: %v\n", err)
				os.Exit(2)
			}
			kn := *keyNum
			if kn == 0 {
				kn = 1
			}
			opts.AeadKeys = map[uint64][]byte{kn: key}
		}
		consumer := flic.NewConsumer(fetcher, opts)
		out, err = consumer.Fetch(rootWire)
		if err != nil {
			fmt.Fprintf(os.Stderr, "flic-get: %v\n", err)
			os.Exit(1)
		}
		stats = consumer.Stats()
	} else {
		store, root, meta, err := flic.LoadStore(flag.Arg(0))
		if err != nil {
			fmt.Fprintf(os.Stderr, "flic-get: %v\n", err)
			os.Exit(1)
		}
		if *keyHex != "" {
			key, err := hex.DecodeString(*keyHex)
			if err != nil {
				fmt.Fprintf(os.Stderr, "flic-get: bad key: %v\n", err)
				os.Exit(2)
			}
			kn := *keyNum
			if kn == 0 {
				kn = meta.KeyNum
			}
			opts.AeadKeys = map[uint64][]byte{kn: key}
		}
		consumer := flic.NewConsumer(store, opts)
		out, err = consumer.Fetch(root)
		if err != nil {
			fmt.Fprintf(os.Stderr, "flic-get: %v\n", err)
			os.Exit(1)
		}
		stats = consumer.Stats()
	}

	if err := os.WriteFile(flag.Arg(1), out, 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "flic-get: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("objects=%d manifests=%d bytes=%d\n", stats.Objects, stats.Manifests, stats.Bytes)
}
