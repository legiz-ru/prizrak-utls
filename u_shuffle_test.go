package tls

import (
	"bytes"
	crand "crypto/rand"
	"fmt"
	"io"
	mrand "math/rand"
	"strings"
	"testing"
	"testing/cryptotest"

	icryptotest "github.com/metacubex/utls/internal/cryptotest"
)

// ShuffleChromeTLSExtensions permutes the movable extensions uniformly and
// leaves GREASE, padding and pre_shared_key where they were. Every swap
// index comes from crypto/rand, so a fixed crypto/rand source reproduces
// the order, and four movable extensions reach all 24 orders about equally
// often. A rotation does not; a shuffle seeded once from crypto/rand is
// what TestShuffleChromeTLSExtensionsDrawsEverySwap catches.
func TestShuffleChromeTLSExtensionsIsUniform(t *testing.T) {
	// cryptotest.SetGlobalRandom panics with the v1.0.0 FIPS 140-3 module.
	icryptotest.MustMinimumFIPS140ModuleVersion(t, "v1.26.0")
	grease, padding := &UtlsGREASEExtension{}, &UtlsPaddingExtension{}
	base := []TLSExtension{
		grease,
		&SNIExtension{},
		&ALPNExtension{},
		padding,
		&StatusRequestExtension{},
		&SessionTicketExtension{},
		&FakePreSharedKeyExtension{},
	}
	movable := []int{1, 2, 4, 5}
	order := func(seed uint64) string {
		cryptotest.SetGlobalRandom(t, seed)
		exts := ShuffleChromeTLSExtensions(append([]TLSExtension(nil), base...))
		if exts[0] != grease || exts[3] != padding || exts[6] != base[6] {
			t.Fatalf("seed %d moved a fixed extension: %v", seed, exts)
		}
		var names []string
		for _, i := range movable {
			names = append(names, extName(exts[i]))
		}
		return strings.Join(names, ",")
	}
	const rounds = 2400
	counts := map[string]int{}
	for seed := uint64(0); seed < rounds; seed++ {
		counts[order(seed)]++
	}
	if len(counts) != 24 {
		t.Fatalf("%d orders of 4 movable extensions in %d hellos, want all 24: %v", len(counts), rounds, counts)
	}
	for o, n := range counts {
		if f := float64(n) / (rounds / 24); f < 0.6 || f > 1.4 {
			t.Errorf("order %s in %d of %d hellos, want about %d", o, n, rounds, rounds/24)
		}
	}
	if order(7) != order(7) {
		t.Error("the same crypto/rand source gave two orders")
	}
}

// Each swap draws its own value from crypto/rand. Sources that agree on
// their first 8 bytes and differ after them give different orders of
// Chrome's extensions; a math/rand source seeded from the first 8 bytes
// would give one order for all of them.
func TestShuffleChromeTLSExtensionsDrawsEverySwap(t *testing.T) {
	spec, err := UTLSIdToSpec(HelloChrome_Auto)
	if err != nil {
		t.Fatal(err)
	}
	saved := crand.Reader
	defer func() { crand.Reader = saved }()
	orders := map[string]bool{}
	for seed := int64(0); seed < 20; seed++ {
		tail := mrand.New(mrand.NewSource(seed))
		crand.Reader = io.MultiReader(bytes.NewReader(make([]byte, 8)), tail)
		var names []string
		for _, ext := range ShuffleChromeTLSExtensions(append([]TLSExtension(nil), spec.Extensions...)) {
			names = append(names, extName(ext))
		}
		orders[strings.Join(names, ",")] = true
	}
	if len(orders) < 2 {
		t.Fatalf("20 crypto/rand sources that share their first 8 bytes gave %d order", len(orders))
	}
}

func extName(ext TLSExtension) string {
	if e, ok := ext.(*GenericExtension); ok {
		return fmt.Sprintf("generic %d", e.Id)
	}
	return fmt.Sprintf("%T", ext)
}
