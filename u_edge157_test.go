package tls

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
	"testing"
)

// captureFixture reads a captured ClientHello record from testdata.
func captureFixture(t *testing.T, name string) []byte {
	t.Helper()
	text, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	data, err := hex.DecodeString(strings.Join(strings.Fields(string(text)), ""))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// wireExtensions lists a ClientHello's extensions in wire order, each as its
// normalized ID and body. chrome155ParseWire groups them by ID, which hides
// which of the two GREASE extensions carries which body.
func wireExtensions(t *testing.T, data []byte) []string {
	t.Helper()
	r := chrome155Reader{t, data, "ClientHello"}
	if len(data) > 0 && data[0] == byte(recordTypeHandshake) {
		r.take(3)
		r = chrome155Reader{t, r.vector(2), "ClientHello handshake"}
	}
	r.take(1)
	r = chrome155Reader{t, r.vector(3), "ClientHello body"}
	r.take(2 + 32)
	r.vector(1) // legacy session id
	r.vector(2) // cipher suites
	r.vector(1) // compression methods
	r = chrome155Reader{t, r.vector(2), "ClientHello extensions"}
	var out []string
	for len(r.b) > 0 {
		id := uint16(r.number(2))
		out = append(out, fmt.Sprintf("%#04x:%s", chrome155NormalizeGREASE(id), chrome155NormalizeExtension(t, id, r.vector(2))))
	}
	return out
}

// compareGREASELayout checks what normalizing GREASE values hides in a
// BoringSSL hello: the capture starts and ends with a GREASE extension, the
// generated hello has the same first and last extension, bodies included,
// and each uses one GREASE group in supported_groups and key_share.
func compareGREASELayout(t *testing.T, capture, generated []byte) {
	t.Helper()
	want, got := wireExtensions(t, capture), wireExtensions(t, generated)
	if len(want) == 0 || len(got) == 0 {
		t.Fatalf("no extensions: capture has %d, generated hello has %d", len(want), len(got))
	}
	grease := fmt.Sprintf("%#04x:", GREASE_PLACEHOLDER)
	if !strings.HasPrefix(want[0], grease) || !strings.HasPrefix(want[len(want)-1], grease) {
		t.Errorf("capture does not start and end with GREASE: %s, %s", want[0], want[len(want)-1])
	}
	if got[0] != want[0] || got[len(got)-1] != want[len(want)-1] {
		t.Errorf("first and last extension\n got: %s, %s\nwant: %s, %s", got[0], got[len(got)-1], want[0], want[len(want)-1])
	}
	for name, hello := range map[string][]byte{"capture": capture, "generated hello": generated} {
		_, _, raw := chrome155ParseWire(t, hello)
		groups, shares := raw[10], raw[51]
		if len(groups) < 4 || len(shares) < 4 || !isGREASEUint16(uint16(groups[2])<<8|uint16(groups[3])) || !bytes.Equal(groups[2:4], shares[2:4]) {
			t.Errorf("%s: key_share does not start with the supported_groups GREASE group", name)
		}
	}
}

// HelloEdge_157 against a fresh Edge 157.0.4341.60 hello: the same cipher
// suites, the same extensions with the same deterministic bodies, the same
// GREASE extensions first and last, and one GREASE group in supported_groups
// and key_share; the order between the GREASE extensions is shuffled in both.
func TestEdge157CapturedClientHello(t *testing.T) {
	fixture := captureFixture(t, "edge157_clienthello.hex")
	want, _, captured := chrome155ParseWire(t, fixture)
	client := chrome155Build(t, HelloEdge_157, chrome155FixtureServerName(t, captured), nil)
	got, _, _ := chrome155ParseWire(t, client.HandshakeState.Hello.Raw)
	chrome155CompareWire(t, want, got)
	compareGREASELayout(t, fixture, client.HandshakeState.Hello.Raw)
}
