package flic

import (
	"fmt"
	"time"

	enc "github.com/named-data/ndnd/std/encoding"
	"github.com/named-data/ndnd/std/engine"
	"github.com/named-data/ndnd/std/engine/face"
	"github.com/named-data/ndnd/std/log"
	"github.com/named-data/ndnd/std/ndn"
	"github.com/named-data/ndnd/std/types/optional"
	"github.com/named-data/ndnd/std/utils"
)

// NewEngineForFace creates an ndnd engine for a face URI.
// Supported: unix:///path, tcp://host:port, or "" for the default client config.
func NewEngineForFace(uri string) (ndn.Engine, error) {
	switch {
	case uri == "":
		return engine.NewBasicEngine(engine.NewDefaultFace()), nil
	case len(uri) > 7 && uri[:7] == "unix://":
		return engine.NewBasicEngine(engine.NewUnixFace(uri[7:])), nil
	case len(uri) > 6 && uri[:6] == "tcp://":
		return engine.NewBasicEngine(face.NewStreamFace("tcp", uri[6:], false)), nil
	default:
		return nil, fmt.Errorf("unsupported face URI %q", uri)
	}
}

// EngineFetcher retrieves Data packets through an ndnd engine.
type EngineFetcher struct {
	app     ndn.Engine
	timeout time.Duration
}

// NewEngineFetcher creates a fetcher backed by an ndnd engine.
func NewEngineFetcher(app ndn.Engine) *EngineFetcher {
	return &EngineFetcher{app: app, timeout: 4 * time.Second}
}

// Fetch implements Fetcher.
func (f *EngineFetcher) Fetch(name enc.Name) (enc.Wire, error) {
	interest, err := f.app.Spec().MakeInterest(name, &ndn.InterestConfig{
		Lifetime: optional.Some(f.timeout),
		Nonce:    utils.ConvertNonce(f.app.Timer().Nonce()),
	}, nil, nil)
	if err != nil {
		return nil, err
	}

	type result struct {
		wire enc.Wire
		err  error
	}
	ch := make(chan result, 1)
	err = f.app.Express(interest, func(args ndn.ExpressCallbackArgs) {
		switch args.Result {
		case ndn.InterestResultData:
			ch <- result{wire: args.RawData}
		case ndn.InterestResultNack:
			ch <- result{err: fmt.Errorf("flic: Interest nacked (reason %d)", args.NackReason)}
		case ndn.InterestResultTimeout:
			ch <- result{err: fmt.Errorf("flic: Interest timed out: %s", name.String())}
		default:
			ch <- result{err: fmt.Errorf("flic: Interest failed: %v", args.Result)}
		}
	})
	if err != nil {
		return nil, err
	}
	select {
	case r := <-ch:
		return r.wire, r.err
	case <-time.After(f.timeout + time.Second):
		return nil, fmt.Errorf("flic: no response for %s", name.String())
	}
}

// Get looks up an object by exact name or by implicit digest.
func (s *MemoryStore) Get(name enc.Name) (enc.Wire, bool) {
	if wire, ok := s.byName[string(name.Bytes())]; ok {
		return wire, true
	}
	if len(name) > 0 && name[len(name)-1].Typ == enc.TypeImplicitSha256DigestComponent {
		var digest Digest
		copy(digest[:], name[len(name)-1].Val)
		if wire, ok := s.byDigest[digest]; ok {
			return wire, true
		}
	}
	return nil, false
}

// Serve answers Interests for the FLIC objects in store under each prefix.
func Serve(app ndn.Engine, store *MemoryStore, prefixes []enc.Name) error {
	for _, prefix := range prefixes {
		prefix := prefix
		err := app.AttachHandler(prefix, func(args ndn.InterestHandlerArgs) {
			wire, ok := store.Get(args.Interest.Name())
			if !ok {
				// Leave missing objects unanswered so the Interest can time out.
				return
			}
			if err := args.Reply(wire); err != nil {
				log.Error(nil, "Unable to reply with FLIC object", "err", err)
			}
		})
		if err != nil {
			return err
		}
		if err := app.RegisterRoute(prefix); err != nil {
			return err
		}
	}
	return nil
}
