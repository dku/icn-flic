package main

import (
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	flic "github.com/dku/icn-flic/ndn-go"
	enc "github.com/named-data/ndnd/std/encoding"
)

func main() {
	faceURI := flag.String("face", "", "forwarder face: unix:///path or tcp://host:port")
	dataPrefix := flag.String("data-prefix", "", "override data prefix")
	manifestPrefix := flag.String("manifest-prefix", "", "override manifest prefix")
	flag.Parse()
	if flag.NArg() != 1 {
		fmt.Fprintf(os.Stderr, "Usage: flic-serve [options] <store-dir>\n")
		flag.PrintDefaults()
		os.Exit(2)
	}

	store, _, meta, err := flic.LoadStore(flag.Arg(0))
	if err != nil {
		fmt.Fprintf(os.Stderr, "flic-serve: %v\n", err)
		os.Exit(1)
	}

	app, err := flic.NewEngineForFace(*faceURI)
	if err != nil {
		fmt.Fprintf(os.Stderr, "flic-serve: %v\n", err)
		os.Exit(1)
	}
	if err := app.Start(); err != nil {
		fmt.Fprintf(os.Stderr, "flic-serve: %v\n", err)
		os.Exit(1)
	}
	defer app.Stop()

	dataName := meta.DataPrefix
	manifestName := meta.ManifestPrefix
	if *dataPrefix != "" {
		dataName = *dataPrefix
	}
	if *manifestPrefix != "" {
		manifestName = *manifestPrefix
	}
	var prefixes []enc.Name
	for _, s := range []string{dataName, manifestName} {
		if s == "" {
			continue
		}
		name, err := enc.NameFromStr(s)
		if err != nil {
			fmt.Fprintf(os.Stderr, "flic-serve: bad prefix %q: %v\n", s, err)
			os.Exit(2)
		}
		prefixes = append(prefixes, name)
	}
	if len(prefixes) == 0 {
		fmt.Fprintf(os.Stderr, "flic-serve: no prefixes to serve\n")
		os.Exit(2)
	}

	if err := flic.Serve(app, store, prefixes); err != nil {
		fmt.Fprintf(os.Stderr, "flic-serve: %v\n", err)
		os.Exit(1)
	}
	for _, prefix := range prefixes {
		fmt.Printf("serving %s\n", prefix.String())
	}
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, os.Interrupt, syscall.SIGTERM)
	<-ch
}
