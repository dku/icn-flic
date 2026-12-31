package main

import (
	"encoding/hex"
	"flag"
	"fmt"
	"os"

	flic "github.com/dku/icn-flic/ndn-go"
	enc "github.com/named-data/ndnd/std/encoding"
)

func schemaName(s flic.Schema) string {
	switch s {
	case flic.SchemaHash:
		return "hash"
	case flic.SchemaPrefix:
		return "prefix"
	case flic.SchemaSegmented:
		return "segmented"
	}
	return "?"
}

func main() {
	flag.Parse()
	if flag.NArg() != 1 {
		fmt.Fprintf(os.Stderr, "Usage: flic-dump <data-file>\n")
		os.Exit(2)
	}
	bytes, err := os.ReadFile(flag.Arg(0))
	if err != nil {
		fmt.Fprintf(os.Stderr, "flic-dump: %v\n", err)
		os.Exit(1)
	}
	data, err := flic.ParseData(enc.Wire{bytes})
	if err != nil {
		fmt.Fprintf(os.Stderr, "flic-dump: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("name: %s\n", data.Name().String())
	fmt.Printf("contentSize: %d\n", len(flic.Content(data)))
	if !flic.IsManifest(data) {
		fmt.Printf("not a FLIC manifest\n")
		return
	}
	m, err := flic.DecodeManifest(flic.Content(data))
	if err != nil {
		fmt.Fprintf(os.Stderr, "flic-dump: %v\n", err)
		os.Exit(1)
	}
	if m.SecurityCtx != nil && m.SecurityCtx.Aead != nil {
		fmt.Printf("  security: AEAD keyNum=%d mode=%d nonce=%s\n",
			m.SecurityCtx.Aead.KeyNum, m.SecurityCtx.Aead.Mode,
			hex.EncodeToString(m.SecurityCtx.Aead.Nonce))
	}
	if len(m.EncryptedNode) > 0 {
		fmt.Printf("  encryptedNode: %d bytes\n", len(m.EncryptedNode))
		fmt.Printf("  authTag: %d bytes\n", len(m.AuthTag))
		return
	}
	node := &m.Node
	if node.Data.SubtreeSize != nil {
		fmt.Printf("  node: subtreeSize=%d groups=%d\n", *node.Data.SubtreeSize, len(node.Groups))
	} else {
		fmt.Printf("  node: groups=%d\n", len(node.Groups))
	}
	if node.Data.SubtreeDigest != nil {
		fmt.Printf("  subtreeDigest=%s\n", hex.EncodeToString(node.Data.SubtreeDigest[:]))
	}
	for _, locator := range node.Data.Locators {
		fmt.Printf("  locator: %s\n", locator.String())
	}
	for _, nc := range node.Data.NcDefs {
		fmt.Printf("  ncdef: id=%d schema=%s", nc.NcID, schemaName(nc.Schema))
		if nc.Prefix != nil {
			fmt.Printf(" prefix=%s", nc.Prefix.String())
		}
		if nc.Schema == flic.SchemaSegmented {
			fmt.Printf(" suffixType=0x%x", nc.SuffixType)
		}
		fmt.Printf(" locators=%d\n", len(nc.Locators))
	}
	for gi, group := range node.Groups {
		fmt.Printf("  group[%d]:", gi)
		if group.Data.NcID != nil {
			fmt.Printf(" ncId=%d", *group.Data.NcID)
		}
		if group.Data.StartSegmentID != nil {
			fmt.Printf(" startSegmentId=%d", *group.Data.StartSegmentID)
		}
		if group.Data.LeafSize != nil {
			fmt.Printf(" leafSize=%d", *group.Data.LeafSize)
		}
		fmt.Printf(" pointers=%d\n", len(group.Pointers))
		for pi, ptr := range group.Pointers {
			fmt.Printf("    ptr[%d] %s", pi, hex.EncodeToString(ptr.Hash[:]))
			if ptr.Size != nil {
				fmt.Printf(" size=%d", *ptr.Size)
			}
			if ptr.SegmentID != nil {
				fmt.Printf(" seg=%d", *ptr.SegmentID)
			}
			if ptr.Link != nil {
				fmt.Printf(" link=%s", ptr.Link.String())
			}
			fmt.Printf("\n")
		}
	}
}
