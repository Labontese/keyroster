package tlog

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"flag"
	"math/big"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/cryptobyte"
	"golang.org/x/crypto/ssh"

	"github.com/Labontese/keyroster/internal/cert"
	"github.com/Labontese/keyroster/internal/krl"
	"github.com/Labontese/keyroster/internal/wire"
)

var update = flag.Bool("update", false, "rewrite the golden vectors in test/vectors")

// vectorPath returns the path of a file in the repository's test/vectors.
func vectorPath(name string) string { return filepath.Join("..", "..", "test", "vectors", name) }

// golden compares got with the named golden file, or rewrites the file
// when -update is set.
func readGolden(t testing.TB, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(vectorPath(name)) //nolint:gosec // G304: fixed test vector path
	if err != nil {
		t.Fatalf("golden vector %s: %v (run go test -run %s -update to create it)", name, err, t.Name())
	}
	return data
}

func writeGolden(t *testing.T, name string, data []byte) {
	t.Helper()
	if err := os.WriteFile(vectorPath(name), data, 0o644); err != nil { //nolint:gosec // G306: public test vector
		t.Fatal(err)
	}
}

// issueVector is the fixed issue leaf of test/vectors/leaf_issue_v1.hex.
func issueVector(t testing.TB) (Leaf, *IssueBody) {
	t.Helper()
	var digest [32]byte
	for i := range digest {
		digest[i] = byte(i)
	}
	body := &IssueBody{
		CARole:        uint8(wire.CARoleUser),
		Serial:        1_700_000_000_000_001,
		PolicyVersion: 0,
		RequestDigest: digest,
		Evidence:      []wire.Evidence{{Type: "admin-sshsig/v1", Blob: []byte("sig")}},
		Cert:          []byte("certificate bytes (test vector)"),
		KeyID:         "kr1/ca=user/sub=u:alice/req=000102030405060708090a0b0c0d0e0f/pol=0/ser=1700000000000001",
	}
	enc, err := body.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return Leaf{Index: 7, TimeMicros: 1_700_000_000_000_002, Kind: KindIssue, Body: enc}, body
}

// TestLeafIssueVector pins the v1 issue-leaf encoding and checks it with a
// decoder written against the format description, not DecodeLeaf.
func TestLeafIssueVector(t *testing.T) {
	leaf, body := issueVector(t)
	got := EncodeLeaf(leaf)
	if *update {
		writeGolden(t, "leaf_issue_v1.hex", []byte(hex.EncodeToString(got)+"\n"))
	}
	want, err := hex.DecodeString(strings.TrimSpace(string(readGolden(t, "leaf_issue_v1.hex"))))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("EncodeLeaf differs from test/vectors/leaf_issue_v1.hex:\n got %x\nwant %x", got, want)
	}

	// Independent decode, by offsets.
	p := want
	take := func(n int) []byte {
		t.Helper()
		if len(p) < n {
			t.Fatalf("vector too short")
		}
		out := p[:n]
		p = p[n:]
		return out
	}
	u16 := func() int { return int(binary.BigEndian.Uint16(take(2))) }
	u24 := func() int { b := take(3); return int(b[0])<<16 | int(b[1])<<8 | int(b[2]) }
	if n := int(take(1)[0]); string(take(n)) != "keyroster/log-leaf/v1" {
		t.Fatal("domain tag")
	}
	if binary.BigEndian.Uint64(take(8)) != 7 || binary.BigEndian.Uint64(take(8)) != 1_700_000_000_000_002 {
		t.Fatal("index or time")
	}
	if take(1)[0] != 1 {
		t.Fatal("kind")
	}
	if u24() != len(p) {
		t.Fatal("body length")
	}
	if take(1)[0] != 1 || binary.BigEndian.Uint64(take(8)) != body.Serial || binary.BigEndian.Uint64(take(8)) != 0 {
		t.Fatal("role, serial or policy")
	}
	if !bytes.Equal(take(32), body.RequestDigest[:]) {
		t.Fatal("request digest")
	}
	ev := take(u24())
	if !bytes.Equal(ev, []byte("\x00\x0fadmin-sshsig/v1\x00\x03sig")) {
		t.Fatalf("evidence %q", ev)
	}
	if string(take(u24())) != string(body.Cert) {
		t.Fatal("cert")
	}
	if string(take(u16())) != body.KeyID {
		t.Fatal("key id")
	}
	if len(p) != 0 {
		t.Fatalf("%d trailing bytes", len(p))
	}

	dec, err := DecodeLeaf(want)
	if err != nil {
		t.Fatal(err)
	}
	if dec.Index != 7 || dec.Kind != KindIssue || !bytes.Equal(dec.Body, leaf.Body) {
		t.Fatalf("DecodeLeaf = %+v", dec)
	}
}

func TestLeafBodiesRoundTrip(t *testing.T) {
	_, issue := issueVector(t)
	refusal := &RefusalBody{PeerUID: 1000, Reason: ReasonBadPrincipal, Detail: "bad_principal"}
	summary := &RefusalSummaryBody{WindowStartMicros: 1, WindowEndMicros: 60_000_001,
		Counts: []ReasonCount{{ReasonPeerNotAllowed, 990}, {ReasonMalformed, 3}}}
	clock := &ClockRegressionBody{NowMicros: 5, HighWaterMicros: 9}
	caInit := &CAInitBody{Keys: []CAInitKey{{Role: "user", PublicKey: []byte{1, 2}, Alg: "ssh-ed25519", Custody: "agent"}}}
	bundle := &BundleInstallBody{BundleVersion: 1, Bundle: []byte("b"), BundleSigs: []byte("bs"), Policy: []byte("p"), PolicySigs: []byte("ps")}
	type encoder interface{ Encode() ([]byte, error) }
	cases := []struct {
		kind   Kind
		body   encoder
		decode func([]byte) (encoder, error)
	}{
		{KindIssue, issue, func(b []byte) (encoder, error) { return DecodeIssueBody(b) }},
		{KindRefusal, refusal, func(b []byte) (encoder, error) { return DecodeRefusalBody(b) }},
		{KindRefusalSummary, summary, func(b []byte) (encoder, error) { return DecodeRefusalSummaryBody(b) }},
		{KindClockRegression, clock, func(b []byte) (encoder, error) { return DecodeClockRegressionBody(b) }},
		{KindCAInit, caInit, func(b []byte) (encoder, error) { return DecodeCAInitBody(b) }},
		{KindBundleInstall, bundle, func(b []byte) (encoder, error) { return DecodeBundleInstallBody(b) }},
	}
	for _, tc := range cases {
		t.Run(tc.kind.String(), func(t *testing.T) {
			enc, err := tc.body.Encode()
			if err != nil {
				t.Fatal(err)
			}
			dec, err := tc.decode(enc)
			if err != nil {
				t.Fatal(err)
			}
			again, err := dec.Encode()
			if err != nil || !bytes.Equal(again, enc) {
				t.Fatalf("re-encode differs: %v", err)
			}
			raw := EncodeLeaf(Leaf{Index: 1, TimeMicros: 2, Kind: tc.kind, Body: enc})
			l, err := DecodeLeaf(raw)
			if err != nil || l.Kind != tc.kind {
				t.Fatalf("DecodeLeaf = %+v, %v", l, err)
			}
			if _, err := tc.decode(append(enc, 0)); !errors.Is(err, ErrMalformedLeaf) {
				t.Fatalf("trailing byte: %v", err)
			}
		})
	}
}

func TestDecodeLeafStrict(t *testing.T) {
	good, _ := issueVector(t)
	raw := EncodeLeaf(good)
	refusal, err := (&RefusalBody{Reason: ReasonMalformed}).Encode()
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string][]byte{
		"empty":            nil,
		"trailing_byte":    append(append([]byte(nil), raw...), 0),
		"truncated":        raw[:len(raw)-1],
		"wrong_domain":     append([]byte{21}, append([]byte("keyroster/log-leaf/v2"), raw[22:]...)...),
		"unknown_kind":     rawKindLeaf(t, Leaf{Kind: Kind(250), Body: refusal}), // a number no plan claims (03-10)
		"body_of_another":  EncodeLeaf(Leaf{Kind: KindIssue, Body: refusal}),
		"summary_no_count": EncodeLeaf(Leaf{Kind: KindRefusalSummary, Body: make([]byte, 18)}),
	}
	for name, data := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := DecodeLeaf(data); !errors.Is(err, ErrMalformedLeaf) {
				t.Fatalf("DecodeLeaf error = %v, want ErrMalformedLeaf", err)
			}
		})
	}
}

// rawKindLeaf builds leaf bytes with an arbitrary kind byte, bypassing
// MarshalLeaf's kind check.
func rawKindLeaf(t *testing.T, l Leaf) []byte {
	t.Helper()
	if _, err := MarshalLeaf(l); err == nil {
		t.Fatalf("MarshalLeaf accepted kind %d", l.Kind)
	}
	valid := EncodeLeaf(Leaf{Index: l.Index, TimeMicros: l.TimeMicros, Kind: KindRefusal, Body: l.Body})
	off := 1 + len(LeafDomain) + 16
	valid[off] = byte(l.Kind)
	return valid
}

func TestRefusalSummaryCanonical(t *testing.T) {
	for name, b := range map[string]*RefusalSummaryBody{
		"zero_count":       {Counts: []ReasonCount{{ReasonMalformed, 0}}},
		"unordered":        {Counts: []ReasonCount{{ReasonMalformed, 1}, {ReasonPeerNotAllowed, 1}}},
		"duplicate_reason": {Counts: []ReasonCount{{ReasonMalformed, 1}, {ReasonMalformed, 1}}},
		"unknown_reason":   {Counts: []ReasonCount{{0, 1}}},
		"window_reversed":  {WindowStartMicros: 2, WindowEndMicros: 1, Counts: []ReasonCount{{ReasonMalformed, 1}}},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := b.Encode(); !errors.Is(err, ErrMalformedLeaf) {
				t.Fatalf("Encode error = %v, want ErrMalformedLeaf", err)
			}
		})
	}
}

// directoryInstallVector is the fixed directory_install leaf of
// test/vectors/leaf_directory_install_v1.hex.
func directoryInstallVector(t testing.TB) (Leaf, *DirectoryInstallBody) {
	t.Helper()
	body := &DirectoryInstallBody{
		Version:       1,
		PolicyVersion: 1,
		Directory:     []byte("directory bytes (test vector)"),
		Sigs:          []byte("sigs (test vector)"),
	}
	enc, err := body.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return Leaf{Index: 8, TimeMicros: 1_700_000_000_000_004, Kind: KindDirectoryInstall, Body: enc}, body
}

// loginIssueVector is the fixed login_issue leaf of
// test/vectors/leaf_login_issue_v1.hex. Its request is the login request
// of test/vectors/login_request_signing_v1.hex, and its evidence blob a
// WebAuthnAssertion of literal bytes, so the leaf vector also pins the
// evidence-blob encoding.
func loginIssueVector(t testing.TB) (Leaf, *LoginIssueBody) {
	t.Helper()
	request, err := hex.DecodeString(strings.TrimSpace(string(readGolden(t, "login_request_signing_v1.hex"))))
	if err != nil {
		t.Fatal(err)
	}
	credID := make([]byte, 16)
	authData := make([]byte, 37)
	for i := range credID {
		credID[i] = byte(i + 1)
	}
	for i := range authData {
		authData[i] = byte(0xa0 + i)
	}
	blob, err := (&wire.WebAuthnAssertion{
		CredentialID:      credID,
		AuthenticatorData: authData,
		ClientDataJSON:    []byte(`{"type":"webauthn.get","challenge":"test-vector","origin":"https://keyroster.example.org","crossOrigin":false}`),
		Signature:         []byte("signature (test vector)"),
	}).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	body := &LoginIssueBody{
		Serial:           1_700_000_000_000_003,
		PolicyVersion:    2,
		DirectoryVersion: 1,
		Request:          request,
		Evidence:         []wire.Evidence{{Type: wire.EvidenceWebAuthnAssertion, Blob: blob}},
		Cert:             []byte("certificate bytes (test vector)"),
		KeyID:            "kr2/ca=user/sub=alice/req=000102030405060708090a0b0c0d0e0f/pol=2/dir=1/roles=admin+ops/ser=1700000000000003",
	}
	enc, err := body.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return Leaf{Index: 9, TimeMicros: 1_700_000_000_000_005, Kind: KindLoginIssue, Body: enc}, body
}

// checkLeafVector compares the encoding of leaf with the named golden
// file (rewritten under -update) and decodes the file back with DecodeLeaf
// and decode, which must reproduce want.
func checkLeafVector(t *testing.T, name string, leaf Leaf, want any, decode func([]byte) (any, error)) {
	t.Helper()
	got, err := MarshalLeaf(leaf)
	if err != nil {
		t.Fatal(err)
	}
	if *update {
		writeGolden(t, name, []byte(hex.EncodeToString(got)+"\n"))
	}
	file, err := hex.DecodeString(strings.TrimSpace(string(readGolden(t, name))))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, file) {
		t.Fatalf("%s differs from the fixture leaf\ngot:  %x\nwant: %x", name, got, file)
	}
	l, err := DecodeLeaf(file)
	if err != nil {
		t.Fatalf("DecodeLeaf(%s): %v", name, err)
	}
	if l.Kind != leaf.Kind || l.Index != leaf.Index || l.TimeMicros != leaf.TimeMicros {
		t.Fatalf("%s decodes to kind %s index %d time %d", name, l.Kind, l.Index, l.TimeMicros)
	}
	body, err := decode(l.Body)
	if err != nil {
		t.Fatalf("decode the body of %s: %v", name, err)
	}
	if !reflect.DeepEqual(body, want) {
		t.Fatalf("%s body decodes to %+v, want %+v", name, body, want)
	}
}

// TestDirectoryInstallLeafVector pins the kind-7 leaf encoding.
func TestDirectoryInstallLeafVector(t *testing.T) {
	leaf, body := directoryInstallVector(t)
	checkLeafVector(t, "leaf_directory_install_v1.hex", leaf, body, func(b []byte) (any, error) { return DecodeDirectoryInstallBody(b) })
}

// TestLoginIssueLeafVector pins the kind-8 leaf encoding, including the
// webauthn-assertion/v1 evidence blob.
func TestLoginIssueLeafVector(t *testing.T) {
	leaf, body := loginIssueVector(t)
	checkLeafVector(t, "leaf_login_issue_v1.hex", leaf, body, func(b []byte) (any, error) { return DecodeLoginIssueBody(b) })
}

// bodyCases runs the three cases every kind-7/8 body test shares:
// round_trip, trailing_byte_refused and decode_leaf_checks_body.
func bodyCases(t *testing.T, leaf Leaf, want any, decode func([]byte) (any, error)) {
	t.Run("round_trip", func(t *testing.T) {
		got, err := decode(leaf.Body)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("round trip: %+v, want %+v", got, want)
		}
		re, err := got.(interface{ Encode() ([]byte, error) }).Encode()
		if err != nil || !bytes.Equal(re, leaf.Body) {
			t.Fatalf("re-encoding differs (%v)", err)
		}
	})
	t.Run("trailing_byte_refused", func(t *testing.T) {
		if _, err := decode(append(bytes.Clone(leaf.Body), 0)); !errors.Is(err, ErrMalformedLeaf) {
			t.Fatalf("decode with a trailing byte = %v, want ErrMalformedLeaf", err)
		}
	})
	t.Run("decode_leaf_checks_body", func(t *testing.T) {
		enc, err := MarshalLeaf(leaf)
		if err != nil {
			t.Fatal(err)
		}
		l, err := DecodeLeaf(enc)
		if err != nil {
			t.Fatalf("DecodeLeaf of a valid %s leaf: %v", leaf.Kind, err)
		}
		if again := EncodeLeaf(l); !bytes.Equal(again, enc) {
			t.Fatal("the leaf does not re-encode to the same bytes")
		}
		cut := leaf
		cut.Body = leaf.Body[:len(leaf.Body)-1]
		bad, err := MarshalLeaf(cut)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := DecodeLeaf(bad); !errors.Is(err, ErrMalformedLeaf) {
			t.Fatalf("DecodeLeaf of a %s leaf with its body cut by one byte = %v, want ErrMalformedLeaf", leaf.Kind, err)
		}
	})
}

// TestDirectoryInstallBody covers the kind-7 body decoder.
func TestDirectoryInstallBody(t *testing.T) {
	leaf, body := directoryInstallVector(t)
	bodyCases(t, leaf, body, func(b []byte) (any, error) { return DecodeDirectoryInstallBody(b) })
	if _, err := (&DirectoryInstallBody{Version: 1, Directory: []byte("d")}).Encode(); !errors.Is(err, ErrMalformedLeaf) {
		t.Fatalf("a body without signatures encodes: %v", err)
	}
}

// TestLoginIssueBody covers the kind-8 body decoder.
func TestLoginIssueBody(t *testing.T) {
	leaf, body := loginIssueVector(t)
	bodyCases(t, leaf, body, func(b []byte) (any, error) { return DecodeLoginIssueBody(b) })
	if _, err := (&LoginIssueBody{Serial: 1, Cert: []byte("c"), KeyID: "k"}).Encode(); !errors.Is(err, ErrMalformedLeaf) {
		t.Fatalf("a body without the request encodes: %v", err)
	}
	if _, err := (&LoginIssueBody{Serial: 1, Request: make([]byte, MaxRequest+1), Cert: []byte("c"), KeyID: "k"}).Encode(); !errors.Is(err, ErrMalformedLeaf) {
		t.Fatalf("a request above MaxRequest encodes: %v", err)
	}
}

// TestDirectoryLimitsMatchWire: every directory and signature set that
// fits the wire messages (InstallDirectory, GetDirectoryResponse) fits a
// directory_install leaf, and no larger one does.
func TestDirectoryLimitsMatchWire(t *testing.T) {
	if wire.MaxDirectory != MaxDocument || wire.MaxDirectorySigs != MaxSigs {
		t.Fatalf("wire.MaxDirectory %d, wire.MaxDirectorySigs %d; want tlog.MaxDocument %d and tlog.MaxSigs %d",
			wire.MaxDirectory, wire.MaxDirectorySigs, MaxDocument, MaxSigs)
	}
}

// revokeVector is the fixed revoke leaf of test/vectors/leaf_revoke_v1.hex.
// Its request is the revoke request of
// test/vectors/revoke_request_signing_v1.hex and its entry a serial under
// a literal CA key blob.
func revokeVector(t testing.TB) (Leaf, *RevokeBody) {
	t.Helper()
	request, err := hex.DecodeString(strings.TrimSpace(string(readGolden(t, "revoke_request_signing_v1.hex"))))
	if err != nil {
		t.Fatal(err)
	}
	body := &RevokeBody{
		PolicyVersion:     3,
		ResolvedAtSeconds: 1_700_000_000,
		Request:           request,
		Evidence:          []wire.Evidence{{Type: wire.EvidenceAdminSSHSIG, Blob: []byte("sig")}},
		Entries: []RevokedEntry{{
			Kind:               RevokedSerial,
			CAKey:              []byte("ca key (test vector)"),
			Serial:             1_700_000_000_000_001,
			ValidBeforeSeconds: 1_700_003_600,
		}},
	}
	enc, err := body.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return Leaf{Index: 10, TimeMicros: 1_700_000_000_000_006, Kind: KindRevoke, Body: enc}, body
}

// krlPublishVector is the fixed krl_publish leaf of
// test/vectors/leaf_krl_publish_v1.hex.
func krlPublishVector(t testing.TB) (Leaf, *KRLPublishBody) {
	t.Helper()
	var sum [32]byte
	for i := range sum {
		sum[i] = byte(0xc0 + i)
	}
	body := &KRLPublishBody{
		KRLVersion:      1,
		BundleVersion:   4,
		IssuedAtSeconds: 1_700_000_000,
		SHA256:          sum,
		Manifest:        []byte("manifest (test vector)"),
		Sig:             []byte("sig (test vector)"),
	}
	enc, err := body.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return Leaf{Index: 11, TimeMicros: 1_700_000_000_000_006, Kind: KindKRLPublish, Body: enc}, body
}

// TestRevokeLeafVector pins the kind-9 leaf encoding, ResolvedAtSeconds
// included (F9: 03-03's audit rule needs no format change).
func TestRevokeLeafVector(t *testing.T) {
	leaf, body := revokeVector(t)
	checkLeafVector(t, "leaf_revoke_v1.hex", leaf, body, func(b []byte) (any, error) { return DecodeRevokeBody(b) })
}

// TestKRLPublishLeafVector pins the kind-10 leaf encoding.
func TestKRLPublishLeafVector(t *testing.T) {
	leaf, body := krlPublishVector(t)
	checkLeafVector(t, "leaf_krl_publish_v1.hex", leaf, body, func(b []byte) (any, error) { return DecodeKRLPublishBody(b) })
}

// TestRevokeBody covers the kind-9 body decoder.
func TestRevokeBody(t *testing.T) {
	leaf, body := revokeVector(t)
	bodyCases(t, leaf, body, func(b []byte) (any, error) { return DecodeRevokeBody(b) })
	if KindRevoke != 9 || KindRevoke.String() != "revoke" {
		t.Fatalf("KindRevoke = %d %q", KindRevoke, KindRevoke)
	}
	for name, b := range map[string]*RevokeBody{
		"no_request":         {Entries: body.Entries},
		"serial_entry_no_ca": {Request: []byte("r"), Entries: []RevokedEntry{{Kind: RevokedSerial, Serial: 1}}},
		"serial_entry_zero":  {Request: []byte("r"), Entries: []RevokedEntry{{Kind: RevokedSerial, CAKey: []byte("k")}}},
		"unknown_entry_kind": {Request: []byte("r"), Entries: []RevokedEntry{{Kind: 4, CAKey: []byte("k"), Serial: 1}}},
		// A serial entry is exact: a key ID or key beside it would let
		// two readers take one leaf for different revocations.
		"serial_entry_with_key_id": {Request: []byte("r"), Entries: []RevokedEntry{{Kind: RevokedSerial, CAKey: []byte("k"), Serial: 1, KeyID: "junk"}}},
		"serial_entry_with_key":    {Request: []byte("r"), Entries: []RevokedEntry{{Kind: RevokedSerial, CAKey: []byte("k"), Serial: 1, Key: []byte("junk")}}},
	} {
		if _, err := b.Encode(); !errors.Is(err, ErrMalformedLeaf) {
			t.Errorf("%s: Encode = %v, want ErrMalformedLeaf", name, err)
		}
	}
	// Every kind carries exactly its own fields (pre-merge review, round
	// 2): a key ID entry the CA key and key ID, a key entry the key alone.
	strict := map[string]RevokedEntry{
		"serial_entry_with_key_id":    {Kind: RevokedSerial, CAKey: []byte("k"), Serial: 1, KeyID: "junk"},
		"serial_entry_with_key":       {Kind: RevokedSerial, CAKey: []byte("k"), Serial: 1, Key: []byte("junk")},
		"key_id_entry_empty":          {Kind: RevokedKeyID, CAKey: []byte("k")},
		"key_id_entry_no_ca":          {Kind: RevokedKeyID, KeyID: "id"},
		"key_id_entry_with_serial":    {Kind: RevokedKeyID, CAKey: []byte("k"), KeyID: "id", Serial: 1},
		"key_id_entry_with_key":       {Kind: RevokedKeyID, CAKey: []byte("k"), KeyID: "id", Key: []byte("junk")},
		"key_entry_empty":             {Kind: RevokedKey},
		"key_entry_with_ca":           {Kind: RevokedKey, Key: []byte("pk"), CAKey: []byte("k")},
		"key_entry_with_serial":       {Kind: RevokedKey, Key: []byte("pk"), Serial: 1},
		"key_entry_with_key_id":       {Kind: RevokedKey, Key: []byte("pk"), KeyID: "id"},
		"key_entry_with_valid_before": {Kind: RevokedKey, Key: []byte("pk"), ValidBeforeSeconds: 1},
	}
	for name, e := range strict {
		if _, err := (&RevokeBody{Request: []byte("r"), Entries: []RevokedEntry{e}}).Encode(); !errors.Is(err, ErrMalformedLeaf) {
			t.Errorf("%s: Encode = %v, want ErrMalformedLeaf", name, err)
		}
	}
	for name, e := range map[string]RevokedEntry{
		"key_id_entry": {Kind: RevokedKeyID, CAKey: []byte("k"), KeyID: "id", ValidBeforeSeconds: 7},
		"key_entry":    {Kind: RevokedKey, Key: []byte("pk")},
	} {
		in := &RevokeBody{Request: []byte("r"), Entries: []RevokedEntry{e}}
		enc, err := in.Encode()
		if err != nil {
			t.Fatalf("%s: Encode = %v", name, err)
		}
		if got, err := DecodeRevokeBody(enc); err != nil || !reflect.DeepEqual(got, in) {
			t.Fatalf("%s: DecodeRevokeBody = %+v, %v; want %+v", name, got, err, in)
		}
	}
	// The decoder refuses the same entries in bytes nobody encoded.
	for name, e := range strict {
		name = "decode_" + name
		var c cryptobyte.Builder
		c.AddUint64(1)
		c.AddUint64(1)
		c.AddUint24LengthPrefixed(func(c *cryptobyte.Builder) { c.AddBytes([]byte("r")) })
		c.AddUint24LengthPrefixed(func(*cryptobyte.Builder) {})
		c.AddUint24LengthPrefixed(func(c *cryptobyte.Builder) {
			c.AddUint8(e.Kind)
			c.AddUint16LengthPrefixed(func(c *cryptobyte.Builder) { c.AddBytes(e.CAKey) })
			c.AddUint64(e.Serial)
			c.AddUint16LengthPrefixed(func(c *cryptobyte.Builder) { c.AddBytes([]byte(e.KeyID)) })
			c.AddUint16LengthPrefixed(func(c *cryptobyte.Builder) { c.AddBytes(e.Key) })
			c.AddUint64(e.ValidBeforeSeconds)
		})
		raw, err := c.Bytes()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := DecodeRevokeBody(raw); !errors.Is(err, ErrMalformedLeaf) {
			t.Errorf("%s: DecodeRevokeBody = %v, want ErrMalformedLeaf", name, err)
		}
	}
	empty := &RevokeBody{Request: []byte("r")}
	enc, err := empty.Encode()
	if err != nil {
		t.Fatalf("a revoke that resolved to no entry: %v", err)
	}
	if got, err := DecodeRevokeBody(enc); err != nil || len(got.Entries) != 0 {
		t.Fatalf("DecodeRevokeBody(no entries) = %+v, %v", got, err)
	}
}

// TestKRLPublishBody covers the kind-10 body decoder.
func TestKRLPublishBody(t *testing.T) {
	leaf, body := krlPublishVector(t)
	bodyCases(t, leaf, body, func(b []byte) (any, error) { return DecodeKRLPublishBody(b) })
	if KindKRLPublish != 10 || KindKRLPublish.String() != "krl_publish" {
		t.Fatalf("KindKRLPublish = %d %q", KindKRLPublish, KindKRLPublish)
	}
	for name, b := range map[string]*KRLPublishBody{
		"version_zero":       {Manifest: []byte("m"), Sig: []byte("s")},
		"no_signature":       {KRLVersion: 1, Manifest: []byte("m")},
		"manifest_too_large": {KRLVersion: 1, Manifest: make([]byte, MaxManifest+1), Sig: []byte("s")},
		"sig_too_large":      {KRLVersion: 1, Manifest: []byte("m"), Sig: make([]byte, MaxManifestSig+1)},
	} {
		if _, err := b.Encode(); !errors.Is(err, ErrMalformedLeaf) {
			t.Errorf("%s: Encode = %v, want ErrMalformedLeaf", name, err)
		}
	}
}

// recoveryVector is the fixed revocation_recovery leaf of
// test/vectors/leaf_revocation_recovery_v1.hex: the request is the signing
// bytes of test/vectors/recovery_request_signing_v1.hex (one import, one
// carried certificate), with one evidence item and three entries, one of
// each kind.
func recoveryVector(t testing.TB) (Leaf, *RecoveryBody) {
	t.Helper()
	req, err := hex.DecodeString(strings.TrimSpace(string(readGolden(t, "recovery_request_signing_v1.hex"))))
	if err != nil {
		t.Fatal(err)
	}
	body := &RecoveryBody{
		PolicyVersion:     3,
		ResolvedAtSeconds: 1_790_000_200,
		Request:           req,
		Evidence:          []wire.Evidence{{Type: "admin-sshsig/v1", Blob: []byte("sig (test vector)")}},
		Entries: []RevokedEntry{
			{Kind: RevokedSerial, CAKey: []byte("ca key (test vector)"), Serial: 1_790_000_000_000_001, ValidBeforeSeconds: 1_790_003_600},
			{Kind: RevokedKeyID, CAKey: []byte("ca key (test vector)"), KeyID: "kr1/ca=user/sub=u:bob/req=abababababababababababababababab/pol=1/ser=7"},
			{Kind: RevokedKey, Key: []byte("public key (test vector)")},
		},
	}
	enc, err := body.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return Leaf{Index: 12, TimeMicros: 1_790_000_200_000_001, Kind: KindRevocationRecovery, Body: enc}, body
}

// TestRecoveryLeafGoldenVector pins the kind-15 leaf encoding (03-06b).
func TestRecoveryLeafGoldenVector(t *testing.T) {
	leaf, body := recoveryVector(t)
	checkLeafVector(t, "leaf_revocation_recovery_v1.hex", leaf, body, func(b []byte) (any, error) { return DecodeRecoveryBody(b) })
	file := strings.TrimSpace(string(readGolden(t, "leaf_revocation_recovery_v1.hex")))
	if tag := hex.EncodeToString(append([]byte{byte(len(LeafDomain))}, LeafDomain...)); !strings.HasPrefix(file, tag) {
		t.Fatalf("the vector does not start with the leaf domain tag %s", LeafDomain)
	}
}

// TestRecoveryBody (03-06b) covers the kind-15 body: it round-trips, and
// the encoder and decoder refuse a request above wire.MaxRecoveryRequest,
// more than MaxRecoveryEntries entries, a body above MaxRecoveryBody, an
// entry carrying fields of another kind and trailing bytes. Kind 14 is
// not of format v1 yet; 15 is.
func TestRecoveryBody(t *testing.T) {
	leaf, body := recoveryVector(t)
	bodyCases(t, leaf, body, func(b []byte) (any, error) { return DecodeRecoveryBody(b) })
	if KindRevocationRecovery != 15 || KindRevocationRecovery.String() != "revocation_recovery" {
		t.Fatalf("KindRevocationRecovery = %d %q", KindRevocationRecovery, KindRevocationRecovery)
	}
	serial := RevokedEntry{Kind: RevokedSerial, CAKey: []byte("k"), Serial: 1}
	for name, b := range map[string]*RecoveryBody{
		"request_too_large": {Request: make([]byte, wire.MaxRecoveryRequest+1)},
		"no_request":        {},
		"entries_over_cap":  {Request: []byte("r"), Entries: make([]RevokedEntry, MaxRecoveryEntries+1)},
		"body_over_cap": {Request: make([]byte, wire.MaxRecoveryRequest), Entries: func() []RevokedEntry {
			// 4096 key entries of 600 bytes take about 2.4 MiB: with the
			// 9 MiB request the body passes 11 MiB.
			es := make([]RevokedEntry, 4096)
			for i := range es {
				es[i] = RevokedEntry{Kind: RevokedKey, Key: bytes.Repeat([]byte{byte(i), byte(i >> 8)}, 300)}
			}
			return es
		}()},
		"entry_kind_fields": {Request: []byte("r"), Entries: []RevokedEntry{{Kind: RevokedSerial, CAKey: []byte("k"), Serial: 1, KeyID: "junk"}}},
	} {
		t.Run(name, func(t *testing.T) {
			if name == "entries_over_cap" {
				for i := range b.Entries {
					b.Entries[i] = serial
				}
			}
			if _, err := b.Encode(); !errors.Is(err, ErrMalformedLeaf) {
				t.Fatalf("Encode = %v, want ErrMalformedLeaf", err)
			}
		})
	}
	t.Run("decode_refuses_over_caps", func(t *testing.T) {
		// Bytes nobody encoded: entries over the cap, and a body over it.
		raw := func(request []byte, entries []RevokedEntry) []byte {
			var c cryptobyte.Builder
			c.AddUint64(1)
			c.AddUint64(1)
			c.AddUint24LengthPrefixed(func(c *cryptobyte.Builder) { c.AddBytes(request) })
			c.AddUint24LengthPrefixed(func(*cryptobyte.Builder) {})
			c.AddUint24LengthPrefixed(func(c *cryptobyte.Builder) { addEntries(c, entries) })
			out, err := c.Bytes()
			if err != nil {
				t.Fatal(err)
			}
			return out
		}
		many := make([]RevokedEntry, MaxRecoveryEntries+1)
		for i := range many {
			many[i] = serial
		}
		if _, err := DecodeRecoveryBody(raw([]byte("r"), many)); !errors.Is(err, ErrMalformedLeaf) {
			t.Fatalf("DecodeRecoveryBody of %d entries = %v", len(many), err)
		}
		if _, err := DecodeRecoveryBody(raw(make([]byte, MaxRecoveryBody), nil)); !errors.Is(err, ErrMalformedLeaf) {
			t.Fatalf("DecodeRecoveryBody of a body above MaxRecoveryBody = %v", err)
		}
	})
	t.Run("trailing_bytes", func(t *testing.T) {
		if _, err := DecodeRecoveryBody(append(bytes.Clone(leaf.Body), 0)); !errors.Is(err, ErrMalformedLeaf) {
			t.Fatalf("DecodeRecoveryBody with a trailing byte = %v", err)
		}
	})
	t.Run("kinds_are_a_set", func(t *testing.T) {
		refusal, err := (&RefusalBody{Reason: ReasonMalformed, Detail: "x"}).Encode()
		if err != nil {
			t.Fatal(err)
		}
		// 12 is in use since 03-10, 13 since 03-11 and 14 since 03-12.
		if !Kind(14).valid() {
			t.Fatal("kind 14 is not valid; it is in use since 03-12")
		}
		for _, k := range []Kind{0, 18, 255} { // 17 is in use since 03-13b
			if _, err := MarshalLeaf(Leaf{Kind: k, Body: refusal}); !errors.Is(err, ErrMalformedLeaf) {
				t.Fatalf("MarshalLeaf accepted kind %d", k)
			}
		}
		enc, err := MarshalLeaf(leaf)
		if err != nil {
			t.Fatalf("MarshalLeaf refused kind 15: %v", err)
		}
		if l, err := DecodeLeaf(enc); err != nil || l.Kind != KindRevocationRecovery {
			t.Fatalf("DecodeLeaf of kind 15 = %+v, %v", l, err)
		}
	})
}

// TestRecoveryCaps: the recovery caps that wire and krl state on their own
// equal tlog's (wire cannot import tlog, so the check is here).
func TestRecoveryCaps(t *testing.T) {
	if wire.MaxRecoveryKRL != krl.MaxKRL {
		t.Fatalf("wire.MaxRecoveryKRL = %d, krl.MaxKRL = %d", wire.MaxRecoveryKRL, krl.MaxKRL)
	}
	if wire.MaxRecoveryCert != MaxCert {
		t.Fatalf("wire.MaxRecoveryCert = %d, tlog.MaxCert = %d", wire.MaxRecoveryCert, MaxCert)
	}
	if krl.MaxRecoveryEntries != MaxRecoveryEntries {
		t.Fatalf("krl.MaxRecoveryEntries = %d, tlog.MaxRecoveryEntries = %d", krl.MaxRecoveryEntries, MaxRecoveryEntries)
	}
	if wire.MaxRecoveryRequest >= MaxRecoveryBody || MaxRecoveryBody > maxBody {
		t.Fatalf("wire.MaxRecoveryRequest %d, MaxRecoveryBody %d, the leaf body cap %d", wire.MaxRecoveryRequest, MaxRecoveryBody, maxBody)
	}
}

// hostForgetVector is the fixed host_forget leaf of
// test/vectors/leaf_host_forget_v1.hex (03-08c): the request is the signing
// bytes of test/vectors/forget_request_signing_v1.hex, with two evidence
// items, policy v3 and directory v6 in force.
func hostForgetVector(t testing.TB) (Leaf, *HostForgetBody) {
	t.Helper()
	req, err := hex.DecodeString(strings.TrimSpace(string(readGolden(t, "forget_request_signing_v1.hex"))))
	if err != nil {
		t.Fatal(err)
	}
	body := &HostForgetBody{
		PolicyVersion:     3,
		DirectoryVersion:  6,
		ResolvedAtSeconds: 1_790_000_100,
		Request:           req,
		Evidence: []wire.Evidence{
			{Type: "admin-sshsig/v1", Blob: []byte("sig one (test vector)")},
			{Type: "admin-sshsig/v1", Blob: []byte("sig two (test vector)")},
		},
	}
	enc, err := body.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return Leaf{Index: 13, TimeMicros: 1_790_000_100_000_001, Kind: KindHostForget, Body: enc}, body
}

// TestHostForgetLeafVector pins the kind-16 leaf encoding (03-08c).
func TestHostForgetLeafVector(t *testing.T) {
	leaf, body := hostForgetVector(t)
	checkLeafVector(t, "leaf_host_forget_v1.hex", leaf, body, func(b []byte) (any, error) { return DecodeHostForgetBody(b) })
	r, err := wire.ParseForgetSigningBytes(body.Request)
	if err != nil || r.ExpectedName != "web1" || !r.ApprovedOnce {
		t.Fatalf("the vector's request = %+v, %v", r, err)
	}
}

// TestHostForgetBody (03-08c) covers the kind-16 body: it round-trips, and
// the encoder and decoder refuse a request above MaxRequest, no request,
// more than wire.MaxEvidence evidence items, an evidence item without a
// type and trailing bytes. Kind 16 is of format v1, host_forget; 18 is
// not (14 is in use since 03-12, 17 since 03-13b).
func TestHostForgetBody(t *testing.T) {
	leaf, body := hostForgetVector(t)
	bodyCases(t, leaf, body, func(b []byte) (any, error) { return DecodeHostForgetBody(b) })
	for name, b := range map[string]*HostForgetBody{
		"request_too_large": {Request: make([]byte, MaxRequest+1)},
		"no_request":        {},
		"five_evidence":     {Request: []byte("r"), Evidence: make([]wire.Evidence, wire.MaxEvidence+1)},
		"evidence_no_type":  {Request: []byte("r"), Evidence: []wire.Evidence{{Blob: []byte("sig")}}},
	} {
		if _, err := b.Encode(); !errors.Is(err, ErrMalformedLeaf) {
			t.Errorf("%s: Encode = %v, want ErrMalformedLeaf", name, err)
		}
	}
	// The decoder refuses what the encoder refuses: five evidence items
	// written by hand.
	var c cryptobyte.Builder
	c.AddUint64(1)
	c.AddUint64(1)
	c.AddUint64(1)
	c.AddUint24LengthPrefixed(func(c *cryptobyte.Builder) { c.AddBytes([]byte("r")) })
	c.AddUint24LengthPrefixed(func(c *cryptobyte.Builder) {
		for range wire.MaxEvidence + 1 {
			add16(c, []byte("admin-sshsig/v1"))
			add16(c, []byte("sig"))
		}
	})
	if raw, err := c.Bytes(); err != nil {
		t.Fatal(err)
	} else if _, err := DecodeHostForgetBody(raw); !errors.Is(err, ErrMalformedLeaf) {
		t.Errorf("DecodeHostForgetBody of five evidence items = %v", err)
	}
	t.Run("kinds_are_a_set", func(t *testing.T) {
		if KindHostForget != 16 || KindHostForget.String() != "host_forget" {
			t.Fatalf("KindHostForget = %d %q", KindHostForget, KindHostForget)
		}
		enc, err := MarshalLeaf(leaf)
		if err != nil {
			t.Fatalf("MarshalLeaf refused kind 16: %v", err)
		}
		if l, err := DecodeLeaf(enc); err != nil || l.Kind != KindHostForget {
			t.Fatalf("DecodeLeaf of kind 16 = %+v, %v", l, err)
		}
		refusal, err := (&RefusalBody{Reason: ReasonMalformed, Detail: "x"}).Encode()
		if err != nil {
			t.Fatal(err)
		}
		for _, k := range []Kind{18} { // 12 is in use since 03-10, 13 since 03-11, 14 since 03-12, 17 since 03-13b
			if _, err := DecodeLeaf(rawKindLeaf(t, Leaf{Kind: k, Body: refusal})); !errors.Is(err, ErrMalformedLeaf) {
				t.Fatalf("DecodeLeaf accepted kind %d", k)
			}
		}
		// A kind-16 leaf whose body is not a host_forget body.
		if _, err := DecodeLeaf(EncodeLeaf(Leaf{Kind: KindHostForget, Body: refusal})); !errors.Is(err, ErrMalformedLeaf) {
			t.Fatalf("DecodeLeaf accepted a kind-16 leaf with a refusal body: %v", err)
		}
	})
}

// TestHostIssueKind: kind 11 is host_issue (03-09). MarshalLeaf accepts a
// host_issue leaf, and DecodeLeaf refuses a kind-11 leaf whose body is
// not a host_issue body.
func TestHostIssueKind(t *testing.T) {
	body, err := (&HostIssueBody{Serial: 1, PolicyVersion: 1, DirectoryVersion: 1, CapSeconds: 90, Request: []byte("r"),
		Evidence: []wire.Evidence{{Type: wire.EvidenceHostPoP, Blob: []byte("s")}}, Cert: []byte("c"), KeyID: "k"}).Encode()
	if err != nil {
		t.Fatal(err)
	}
	enc, err := MarshalLeaf(Leaf{Kind: KindHostIssue, Body: body})
	if err != nil {
		t.Fatalf("MarshalLeaf refused kind 11: %v", err)
	}
	if l, err := DecodeLeaf(enc); err != nil || l.Kind != KindHostIssue || KindHostIssue.String() != "host_issue" {
		t.Fatalf("DecodeLeaf of kind 11 = %+v, %v", l, err)
	}
	refusal, err := (&RefusalBody{Reason: ReasonMalformed, Detail: "x"}).Encode()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeLeaf(EncodeLeaf(Leaf{Kind: KindHostIssue, Body: refusal})); !errors.Is(err, ErrMalformedLeaf) {
		t.Fatalf("DecodeLeaf accepted a kind-11 leaf with a refusal body: %v", err)
	}
}

// zeroReader is a deterministic random source for the vectors.
type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

// hostIssueVector is the kind-11 leaf of the vector (03-09): the request of
// host_issue_request_signing_v1.hex, its evidence, and a 90 s certificate
// for its key from a fixed host CA, CapSeconds 90.
func hostIssueVector(t testing.TB) (Leaf, *HostIssueBody) {
	t.Helper()
	request, err := hex.DecodeString(strings.TrimSpace(string(readGolden(t, "host_issue_request_signing_v1.hex"))))
	if err != nil {
		t.Fatal(err)
	}
	req, err := wire.ParseHostIssueSigningBytes(request)
	if err != nil {
		t.Fatal(err)
	}
	hostKey, err := ssh.ParsePublicKey(req.HostKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, ed25519.SeedSize)))
	if err != nil {
		t.Fatal(err)
	}
	const serial = 1_700_000_000_000_005
	kid := cert.KeyID{V3: true, CA: "host", Subject: "web1", Request: "000102030405060708090a0b0c0d0e0f", Policy: 2, Directory: 3, Serial: serial}
	c, err := cert.Build(cert.Request{Profile: cert.Profile{CertType: ssh.HostCert, MaxTTL: 90 * time.Second}, Subject: hostKey,
		Principals: []string{"web1"}, Now: time.Unix(1_700_000_000, 0), ValidFor: 90 * time.Second, KeyID: kid, Serial: serial}, ca, zeroReader{})
	if err != nil {
		t.Fatal(err)
	}
	body := &HostIssueBody{
		Serial: serial, PolicyVersion: 2, DirectoryVersion: 3, CapSeconds: 90,
		Request:  request,
		Evidence: []wire.Evidence{{Type: wire.EvidenceHostPoP, Blob: []byte("host pop (test vector)")}},
		Cert:     c.Marshal(),
		KeyID:    c.KeyId,
	}
	enc, err := body.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return Leaf{Index: 14, TimeMicros: 1_700_000_000_000_006, Kind: KindHostIssue, Body: enc}, body
}

// TestHostIssueLeafVector pins the kind-11 leaf encoding (03-09); its
// certificate lives exactly its CapSeconds.
func TestHostIssueLeafVector(t *testing.T) {
	leaf, body := hostIssueVector(t)
	checkLeafVector(t, "leaf_host_issue_v1.hex", leaf, body, func(b []byte) (any, error) { return DecodeHostIssueBody(b) })
	pub, err := ssh.ParsePublicKey(body.Cert)
	if err != nil {
		t.Fatal(err)
	}
	c := pub.(*ssh.Certificate)
	if c.ValidBefore-c.ValidAfter-300 != body.CapSeconds {
		t.Fatalf("the vector's certificate lives %d s, its CapSeconds is %d", c.ValidBefore-c.ValidAfter-300, body.CapSeconds)
	}
}

// TestHostIssueBody: the strict decoder refuses trailing bytes, an
// oversize certificate and an oversize key ID (03-09).
func TestHostIssueBody(t *testing.T) {
	leaf, body := hostIssueVector(t)
	bodyCases(t, leaf, body, func(b []byte) (any, error) { return DecodeHostIssueBody(b) })
	big := *body
	big.Cert = make([]byte, MaxCert+1)
	if _, err := big.Encode(); !errors.Is(err, ErrMalformedLeaf) {
		t.Fatalf("an oversize certificate encodes: %v", err)
	}
	big = *body
	big.KeyID = strings.Repeat("k", MaxKeyID+1)
	if _, err := big.Encode(); !errors.Is(err, ErrMalformedLeaf) {
		t.Fatalf("an oversize key ID encodes: %v", err)
	}
}

// probeIssueVector is the fixed probe_issue leaf (03-10): the probe
// request of the wire signing vector (negative, host web1), a probe
// certificate of the machine-CA test key that lives exactly its
// CapSeconds, with the two probe options and no extension.
func probeIssueVector(t testing.TB) (Leaf, *ProbeIssueBody) {
	t.Helper()
	request, err := hex.DecodeString(strings.TrimSpace(string(readGolden(t, "probe_issue_request_signing_v1.hex"))))
	if err != nil {
		t.Fatal(err)
	}
	req, err := wire.ParseProbeIssueSigningBytes(request)
	if err != nil {
		t.Fatal(err)
	}
	probeKey, err := ssh.ParsePublicKey(req.ProbeKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize)))
	if err != nil {
		t.Fatal(err)
	}
	const serial = 1_700_000_000_000_009
	kid := cert.KeyID{V3: true, CA: "machine", Subject: "probe.web1", Request: "000102030405060708090a0b0c0d0e0f", Policy: 2, Directory: 3, Serial: serial}
	opts := map[string]string{"force-command": "/bin/false", "source-address": "127.0.0.0/8,::1/128"}
	c, err := cert.Build(cert.Request{Profile: cert.Profile{CertType: ssh.UserCert, MaxTTL: 90 * time.Second,
		AllowedCriticalOptions: []string{"force-command", "source-address"}, ReservedPrincipals: true}, Subject: probeKey,
		Principals: []string{"keyroster-probe:web1"}, Now: time.Unix(1_700_000_000, 0), ValidFor: 90 * time.Second, KeyID: kid,
		Serial: serial, CriticalOptions: opts}, ca, zeroReader{})
	if err != nil {
		t.Fatal(err)
	}
	body := &ProbeIssueBody{
		Serial: serial, Negative: req.Negative, PolicyVersion: 2, DirectoryVersion: 3, CapSeconds: 90,
		Request: request,
		Evidence: []wire.Evidence{{Type: wire.EvidenceHostPoP, Blob: []byte("host pop (test vector)")},
			{Type: wire.EvidenceProbePoP, Blob: []byte("probe pop (test vector)")}},
		Cert:  c.Marshal(),
		KeyID: c.KeyId,
	}
	enc, err := body.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return Leaf{Index: 15, TimeMicros: 1_700_000_000_000_010, Kind: KindProbeIssue, Body: enc}, body
}

// TestProbeIssueLeafVector pins the kind-12 leaf encoding (03-10); its
// certificate lives exactly its CapSeconds.
func TestProbeIssueLeafVector(t *testing.T) {
	leaf, body := probeIssueVector(t)
	checkLeafVector(t, "leaf_probe_issue_v1.hex", leaf, body, func(b []byte) (any, error) { return DecodeProbeIssueBody(b) })
	pub, err := ssh.ParsePublicKey(body.Cert)
	if err != nil {
		t.Fatal(err)
	}
	c := pub.(*ssh.Certificate)
	if c.ValidBefore-c.ValidAfter-300 != body.CapSeconds || !body.Negative || KindProbeIssue != 12 || KindProbeIssue.String() != "probe_issue" {
		t.Fatalf("the vector: lifetime %d s, CapSeconds %d, negative %t, kind %d %s", c.ValidBefore-c.ValidAfter-300,
			body.CapSeconds, body.Negative, KindProbeIssue, KindProbeIssue)
	}
}

// TestProbeIssueBody: the strict decoder, the negative flag and the one
// derivation of the revoked entry (03-10).
func TestProbeIssueBody(t *testing.T) {
	leaf, body := probeIssueVector(t)
	bodyCases(t, leaf, body, func(b []byte) (any, error) { return DecodeProbeIssueBody(b) })
	t.Run("revoked_entries_negative_only", func(t *testing.T) {
		pub, err := ssh.ParsePublicKey(body.Cert)
		if err != nil {
			t.Fatal(err)
		}
		c := pub.(*ssh.Certificate)
		got, err := body.RevokedEntries()
		if err != nil {
			t.Fatal(err)
		}
		want := []RevokedEntry{{Kind: RevokedSerial, CAKey: c.SignatureKey.Marshal(), Serial: body.Serial, ValidBeforeSeconds: c.ValidBefore}}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("RevokedEntries = %+v, want %+v", got, want)
		}
		pos := *body
		pos.Negative = false
		if got, err := pos.RevokedEntries(); err != nil || len(got) != 0 {
			t.Fatalf("a positive body gives %+v, %v; want nothing", got, err)
		}
		other := *body
		other.Serial++
		if _, err := other.RevokedEntries(); !errors.Is(err, ErrMalformedLeaf) {
			t.Fatalf("a body whose serial is not its certificate's gives %v", err)
		}
	})
	t.Run("negative_flag_strict", func(t *testing.T) {
		// The flag is the byte after the 8-byte serial.
		for _, v := range []byte{0, 1} {
			b := bytes.Clone(leaf.Body)
			b[8] = v
			got, err := DecodeProbeIssueBody(b)
			if err != nil || got.Negative != (v == 1) {
				t.Fatalf("flag %d: %+v, %v", v, got, err)
			}
		}
		for _, v := range []byte{2, 0x80, 0xff} {
			b := bytes.Clone(leaf.Body)
			b[8] = v
			if _, err := DecodeProbeIssueBody(b); !errors.Is(err, ErrMalformedLeaf) {
				t.Errorf("flag %#x decodes: %v", v, err)
			}
			l := leaf
			l.Body = b
			if _, err := DecodeLeaf(EncodeLeaf(l)); !errors.Is(err, ErrMalformedLeaf) {
				t.Errorf("a leaf with flag %#x decodes: %v", v, err)
			}
		}
	})
	t.Run("size_bounds", func(t *testing.T) {
		for name, edit := range map[string]func(*ProbeIssueBody){
			"cert_oversize":    func(b *ProbeIssueBody) { b.Cert = make([]byte, MaxCert+1) },
			"cert_empty":       func(b *ProbeIssueBody) { b.Cert = nil },
			"key_id_oversize":  func(b *ProbeIssueBody) { b.KeyID = strings.Repeat("k", MaxKeyID+1) },
			"key_id_empty":     func(b *ProbeIssueBody) { b.KeyID = "" },
			"request_oversize": func(b *ProbeIssueBody) { b.Request = make([]byte, MaxRequest+1) },
			"request_empty":    func(b *ProbeIssueBody) { b.Request = nil },
			"too_much_evidence": func(b *ProbeIssueBody) {
				b.Evidence = make([]wire.Evidence, wire.MaxEvidence+1)
				for i := range b.Evidence {
					b.Evidence[i] = wire.Evidence{Type: "x"}
				}
			},
			"evidence_blob_oversize": func(b *ProbeIssueBody) { b.Evidence[0].Blob = make([]byte, wire.MaxEvidenceBlob+1) },
		} {
			b := *body
			b.Evidence = slices.Clone(body.Evidence)
			edit(&b)
			if _, err := b.Encode(); !errors.Is(err, ErrMalformedLeaf) {
				t.Errorf("%s encodes: %v", name, err)
			}
		}
	})
}

// machineIssueVector is the kind-13 leaf of the vector (03-11): the
// request of machine_issue_request_signing_v1.hex, its evidence, and a
// 90 s user certificate for its key from a fixed machine CA, CapSeconds 90.
func machineIssueVector(t testing.TB) (Leaf, *MachineIssueBody) {
	t.Helper()
	request, err := hex.DecodeString(strings.TrimSpace(string(readGolden(t, "machine_issue_request_signing_v1.hex"))))
	if err != nil {
		t.Fatal(err)
	}
	req, err := wire.ParseMachineIssueSigningBytes(request)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ssh.ParsePublicKey(req.MachineKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{8}, ed25519.SeedSize)))
	if err != nil {
		t.Fatal(err)
	}
	const serial = 1_700_000_000_000_011
	kid := cert.KeyID{V3: true, CA: "machine", Subject: "ci", Request: "000102030405060708090a0b0c0d0e0f", Policy: 2, Directory: 3, Serial: serial}
	c, err := cert.Build(cert.Request{Profile: cert.Profile{CertType: ssh.UserCert, MaxTTL: 90 * time.Second}, Subject: key,
		Principals: []string{"deploy"}, Now: time.Unix(1_700_000_000, 0), ValidFor: 90 * time.Second, KeyID: kid, Serial: serial}, ca, zeroReader{})
	if err != nil {
		t.Fatal(err)
	}
	body := &MachineIssueBody{
		Serial: serial, PolicyVersion: 2, DirectoryVersion: 3, CapSeconds: 90,
		Request:  request,
		Evidence: []wire.Evidence{{Type: wire.EvidenceMachinePoP, Blob: []byte("machine pop (test vector)")}},
		Cert:     c.Marshal(),
		KeyID:    c.KeyId,
	}
	enc, err := body.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return Leaf{Index: 16, TimeMicros: 1_700_000_000_000_012, Kind: KindMachineIssue, Body: enc}, body
}

// TestMachineIssueBody covers the kind-13 body (03-11): the round trip,
// the strict decoder, the golden vector (checked by offsets written from
// the format, not only by the encoder) and the kind constants.
func TestMachineIssueBody(t *testing.T) {
	leaf, body := machineIssueVector(t)
	t.Run("roundtrip", func(t *testing.T) {
		got, err := DecodeMachineIssueBody(leaf.Body)
		if err != nil || !reflect.DeepEqual(got, body) {
			t.Fatalf("round trip: %+v, %v", got, err)
		}
		re, err := got.Encode()
		if err != nil || !bytes.Equal(re, leaf.Body) {
			t.Fatalf("re-encoding differs (%v)", err)
		}
		enc, err := MarshalLeaf(leaf)
		if err != nil {
			t.Fatal(err)
		}
		if l, err := DecodeLeaf(enc); err != nil || l.Kind != KindMachineIssue || !bytes.Equal(EncodeLeaf(l), enc) {
			t.Fatalf("DecodeLeaf of a machine_issue leaf: %+v, %v", l, err)
		}
	})
	t.Run("strict_decode", func(t *testing.T) {
		for name, b := range map[string][]byte{"trailing": append(bytes.Clone(leaf.Body), 0), "truncated": leaf.Body[:len(leaf.Body)-1], "empty": nil} {
			if _, err := DecodeMachineIssueBody(b); !errors.Is(err, ErrMalformedLeaf) {
				t.Errorf("%s: %v, want ErrMalformedLeaf", name, err)
			}
			if _, err := DecodeLeaf(EncodeLeaf(Leaf{Kind: KindMachineIssue, Body: b})); !errors.Is(err, ErrMalformedLeaf) {
				t.Errorf("DecodeLeaf %s: %v, want ErrMalformedLeaf", name, err)
			}
		}
		for name, edit := range map[string]func(*MachineIssueBody){
			"cert_too_large":    func(b *MachineIssueBody) { b.Cert = make([]byte, MaxCert+1) },
			"key_id_too_large":  func(b *MachineIssueBody) { b.KeyID = strings.Repeat("k", MaxKeyID+1) },
			"request_too_large": func(b *MachineIssueBody) { b.Request = make([]byte, MaxRequest+1) },
			"no_request":        func(b *MachineIssueBody) { b.Request = nil },
			"evidence_no_type":  func(b *MachineIssueBody) { b.Evidence = []wire.Evidence{{Blob: []byte("x")}} },
		} {
			big := *body
			edit(&big)
			if _, err := big.Encode(); !errors.Is(err, ErrMalformedLeaf) {
				t.Errorf("%s encodes: %v", name, err)
			}
		}
	})
	t.Run("golden_vector", func(t *testing.T) {
		checkLeafVector(t, "leaf_machine_issue_v1.hex", leaf, body, func(b []byte) (any, error) { return DecodeMachineIssueBody(b) })
		file, err := hex.DecodeString(strings.TrimSpace(string(readGolden(t, "leaf_machine_issue_v1.hex"))))
		if err != nil {
			t.Fatal(err)
		}
		l, err := DecodeLeaf(file)
		if err != nil {
			t.Fatal(err)
		}
		// Independent decode of the body by offsets: four uint64, three
		// uint24-prefixed fields, a uint16-prefixed key ID.
		p := l.Body
		take := func(n int) []byte {
			t.Helper()
			if len(p) < n {
				t.Fatal("vector body too short")
			}
			out := p[:n]
			p = p[n:]
			return out
		}
		u64 := func() uint64 { return binary.BigEndian.Uint64(take(8)) }
		u24 := func() []byte { b := take(3); return take(int(b[0])<<16 | int(b[1])<<8 | int(b[2])) }
		if s, pv, dv, cs := u64(), u64(), u64(), u64(); s != 1_700_000_000_000_011 || pv != 2 || dv != 3 || cs != 90 {
			t.Fatalf("fixed fields %d %d %d %d", s, pv, dv, cs)
		}
		request, evidence, certB := u24(), u24(), u24()
		keyID := take(int(binary.BigEndian.Uint16(take(2))))
		if len(p) != 0 {
			t.Fatal("trailing bytes in the vector body")
		}
		wantReq, err := hex.DecodeString(strings.TrimSpace(string(readGolden(t, "machine_issue_request_signing_v1.hex"))))
		if err != nil {
			t.Fatal(err)
		}
		var wantEv []byte
		wantEv = binary.BigEndian.AppendUint16(wantEv, uint16(len("machine-pop/v1")))
		wantEv = append(wantEv, "machine-pop/v1"...)
		wantEv = binary.BigEndian.AppendUint16(wantEv, uint16(len("machine pop (test vector)")))
		wantEv = append(wantEv, "machine pop (test vector)"...)
		if !bytes.Equal(request, wantReq) || !bytes.Equal(evidence, wantEv) || !bytes.Equal(certB, body.Cert) ||
			string(keyID) != "kr3/ca=machine/sub=ci/req=000102030405060708090a0b0c0d0e0f/pol=2/dir=3/ser=1700000000000011" {
			t.Fatalf("the vector's fields differ from the format: key ID %q", keyID)
		}
		pub, err := ssh.ParsePublicKey(certB)
		if err != nil {
			t.Fatal(err)
		}
		if c := pub.(*ssh.Certificate); c.ValidBefore-c.ValidAfter-300 != 90 || c.CertType != ssh.UserCert {
			t.Fatalf("the vector's certificate lives %d s", c.ValidBefore-c.ValidAfter-300)
		}
	})
	t.Run("kind_constants", func(t *testing.T) {
		if KindMachineIssue != 13 || KindMachineIssue.String() != "machine_issue" || !KindMachineIssue.valid() || !Kind(14).valid() || Kind(14).String() != "ca_generation" {
			t.Fatalf("KindMachineIssue = %d %q valid %t; 14 valid %t %q, expected valid ca_generation", KindMachineIssue, KindMachineIssue, KindMachineIssue.valid(), Kind(14).valid(), Kind(14))
		}
	})
}

// caGenerationVector is the fixed ca_generation leaf of
// test/vectors/leaf_ca_generation_v1.hex (03-12): generation 2 of the user
// CA, the Ed25519 key whose seed is 0x00 to 0x1f, custody software, at
// index 7.
func caGenerationVector(t testing.TB) (Leaf, *CAGenerationBody) {
	t.Helper()
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(i)
	}
	pub, err := ssh.NewPublicKey(ed25519.NewKeyFromSeed(seed).Public())
	if err != nil {
		t.Fatal(err)
	}
	body := &CAGenerationBody{Role: "user", Generation: 2, PublicKey: pub.Marshal(), Alg: ssh.KeyAlgoED25519, Custody: "software"}
	enc, err := body.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return Leaf{Index: 7, TimeMicros: 1_700_000_000_000_007, Kind: KindCAGeneration, Body: enc}, body
}

// TestCAGenerationBody (03-12) covers the kind-14 body: it round-trips, and
// the encoder and decoder refuse a generation below 2 (generation 1 is
// ca_init's), an empty or oversize field and trailing bytes. Kind 14 is
// of format v1, ca_generation.
func TestCAGenerationBody(t *testing.T) {
	leaf, body := caGenerationVector(t)
	bodyCases(t, leaf, body, func(b []byte) (any, error) { return DecodeCAGenerationBody(b) })
	raw := func(role string, gen uint32, pub []byte, alg, custody string) []byte {
		var c cryptobyte.Builder
		add16(&c, []byte(role))
		c.AddUint32(gen)
		add16(&c, pub)
		add16(&c, []byte(alg))
		add16(&c, []byte(custody))
		return c.BytesOrPanic()
	}
	t.Run("generation_below_2_refused", func(t *testing.T) {
		for _, gen := range []uint32{0, 1} {
			b := *body
			b.Generation = gen
			if _, err := b.Encode(); !errors.Is(err, ErrMalformedLeaf) {
				t.Fatalf("Encode of generation %d = %v", gen, err)
			}
			if _, err := DecodeCAGenerationBody(raw(b.Role, gen, b.PublicKey, b.Alg, b.Custody)); !errors.Is(err, ErrMalformedLeaf) {
				t.Fatalf("DecodeCAGenerationBody of generation %d = %v", gen, err)
			}
		}
	})
	t.Run("empty_field_refused", func(t *testing.T) {
		for name, b := range map[string]CAGenerationBody{
			"role": {Generation: 2, PublicKey: body.PublicKey, Alg: body.Alg, Custody: body.Custody},
			"key":  {Role: "user", Generation: 2, Alg: body.Alg, Custody: body.Custody},
			"alg":  {Role: "user", Generation: 2, PublicKey: body.PublicKey, Custody: body.Custody},
			"cust": {Role: "user", Generation: 2, PublicKey: body.PublicKey, Alg: body.Alg},
		} {
			if _, err := b.Encode(); !errors.Is(err, ErrMalformedLeaf) {
				t.Fatalf("Encode without %s = %v", name, err)
			}
			if _, err := DecodeCAGenerationBody(raw(b.Role, b.Generation, b.PublicKey, b.Alg, b.Custody)); !errors.Is(err, ErrMalformedLeaf) {
				t.Fatalf("DecodeCAGenerationBody without %s = %v", name, err)
			}
		}
	})
	t.Run("oversize_field_refused", func(t *testing.T) {
		big := strings.Repeat("x", maxCAInitField+1)
		for name, b := range map[string]CAGenerationBody{
			"role": {Role: big, Generation: 2, PublicKey: body.PublicKey, Alg: body.Alg, Custody: body.Custody},
			"key":  {Role: "user", Generation: 2, PublicKey: []byte(big), Alg: body.Alg, Custody: body.Custody},
			"alg":  {Role: "user", Generation: 2, PublicKey: body.PublicKey, Alg: big, Custody: body.Custody},
			"cust": {Role: "user", Generation: 2, PublicKey: body.PublicKey, Alg: body.Alg, Custody: big},
		} {
			if _, err := b.Encode(); !errors.Is(err, ErrMalformedLeaf) {
				t.Fatalf("Encode with an oversize %s = %v", name, err)
			}
			if _, err := DecodeCAGenerationBody(raw(b.Role, b.Generation, b.PublicKey, b.Alg, b.Custody)); !errors.Is(err, ErrMalformedLeaf) {
				t.Fatalf("DecodeCAGenerationBody with an oversize %s = %v", name, err)
			}
		}
	})
	t.Run("kind_name", func(t *testing.T) {
		if KindCAGeneration != 14 || KindCAGeneration.String() != "ca_generation" || !KindCAGeneration.valid() {
			t.Fatalf("KindCAGeneration = %d %q valid %t", KindCAGeneration, KindCAGeneration, KindCAGeneration.valid())
		}
	})
}

// TestCAGenerationLeafVector pins the kind-14 leaf encoding (03-12).
func TestCAGenerationLeafVector(t *testing.T) {
	leaf, body := caGenerationVector(t)
	checkLeafVector(t, "leaf_ca_generation_v1.hex", leaf, body, func(b []byte) (any, error) { return DecodeCAGenerationBody(b) })
	// independent_layout reads the vector with cryptobyte, not with
	// DecodeLeaf, so the vector does not confirm itself.
	t.Run("independent_layout", func(t *testing.T) {
		file, err := hex.DecodeString(strings.TrimSpace(string(readGolden(t, "leaf_ca_generation_v1.hex"))))
		if err != nil {
			t.Fatal(err)
		}
		s := cryptobyte.String(file)
		var (
			tag, b, role, pub, alg, custody cryptobyte.String
			index, tm                       uint64
			kind                            uint8
			gen                             uint32
		)
		if !s.ReadUint8LengthPrefixed(&tag) || string(tag) != "keyroster/log-leaf/v1" ||
			!s.ReadUint64(&index) || index != 7 || !s.ReadUint64(&tm) || tm != 1_700_000_000_000_007 ||
			!s.ReadUint8(&kind) || kind != 14 || !s.ReadUint24LengthPrefixed(&b) || !s.Empty() {
			t.Fatalf("the vector's leaf header: tag %q index %d time %d kind %d", tag, index, tm, kind)
		}
		if !b.ReadUint16LengthPrefixed(&role) || string(role) != "user" || !b.ReadUint32(&gen) || gen != 2 ||
			!b.ReadUint16LengthPrefixed(&pub) || !b.ReadUint16LengthPrefixed(&alg) || string(alg) != "ssh-ed25519" ||
			!b.ReadUint16LengthPrefixed(&custody) || string(custody) != "software" || !b.Empty() {
			t.Fatalf("the vector's body: role %q generation %d alg %q custody %q", role, gen, alg, custody)
		}
		// The SSH wire encoding of the Ed25519 key with seed 0x00..0x1f:
		// string "ssh-ed25519", string of the 32-byte public key.
		seed := make([]byte, ed25519.SeedSize)
		for i := range seed {
			seed[i] = byte(i)
		}
		edPub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
		var w cryptobyte.Builder
		w.AddUint32LengthPrefixed(func(w *cryptobyte.Builder) { w.AddBytes([]byte("ssh-ed25519")) })
		w.AddUint32LengthPrefixed(func(w *cryptobyte.Builder) { w.AddBytes(edPub) })
		if !bytes.Equal(pub, w.BytesOrPanic()) {
			t.Fatalf("the vector's key is %x", []byte(pub))
		}
	})
}

// seededKey is the SSH wire encoding of the Ed25519 key whose seed is the
// 32 bytes first, first+1, ...
func seededKey(t testing.TB, first byte) []byte {
	t.Helper()
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = first + byte(i) //nolint:gosec // G115: i is below 32
	}
	pub, err := ssh.NewPublicKey(ed25519.NewKeyFromSeed(seed).Public())
	if err != nil {
		t.Fatal(err)
	}
	return pub.Marshal()
}

// paddedRSAKey returns an RSA public key whose wire encoding writes the
// exponent 65537 with a leading zero byte, which parses, and the parsed
// key, whose Marshal is the canonical encoding.
func paddedRSAKey(t testing.TB) ([]byte, ssh.PublicKey) {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	blob := ssh.Marshal(struct {
		Name string
		E    []byte
		N    *big.Int
	}{ssh.KeyAlgoRSA, []byte{0, 1, 0, 1}, k.N})
	pub, err := ssh.ParsePublicKey(blob)
	if err != nil {
		t.Fatalf("the padded RSA key does not parse: %v", err)
	}
	if bytes.Equal(pub.Marshal(), blob) || k.E != 65537 {
		t.Fatal("the padded RSA key is canonical")
	}
	return blob, pub
}

// logKeyHandoverVector is a log_key_handover leaf (03-13b): trust bundle
// v2 changes the log key from the Ed25519 key with seed 0x00..0x1f to the
// one with seed 0x20..0x3f, at index 9.
func logKeyHandoverVector(t testing.TB) (Leaf, *LogKeyHandoverBody) {
	t.Helper()
	body := &LogKeyHandoverBody{BundleVersion: 2, OldKey: seededKey(t, 0), NewKey: seededKey(t, 0x20)}
	enc, err := body.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return Leaf{Index: 9, TimeMicros: 1_700_000_000_000_009, Kind: KindLogKeyHandover, Body: enc}, body
}

// TestLogKeyHandoverBody (03-13b) covers the kind-17 body: it round-trips,
// and the encoder and decoder refuse two equal keys, a key that does not
// parse and short or trailing bytes. Kind 17 is of format v1,
// log_key_handover.
func TestLogKeyHandoverBody(t *testing.T) {
	leaf, body := logKeyHandoverVector(t)
	bodyCases(t, leaf, body, func(b []byte) (any, error) { return DecodeLogKeyHandoverBody(b) })
	raw := func(version uint64, old, next []byte) []byte {
		var c cryptobyte.Builder
		c.AddUint64(version)
		add16(&c, old)
		add16(&c, next)
		return c.BytesOrPanic()
	}
	t.Run("layout", func(t *testing.T) {
		if !bytes.Equal(leaf.Body, raw(2, body.OldKey, body.NewKey)) {
			t.Fatalf("the body is %x, want the version as uint64, then the old and the new key, uint16-length-prefixed", leaf.Body)
		}
	})
	t.Run("equal_keys_refused", func(t *testing.T) {
		b := LogKeyHandoverBody{BundleVersion: 2, OldKey: body.OldKey, NewKey: body.OldKey}
		if _, err := b.Encode(); !errors.Is(err, ErrMalformedLeaf) {
			t.Fatalf("Encode of two equal keys = %v", err)
		}
		if _, err := DecodeLogKeyHandoverBody(raw(2, body.OldKey, body.OldKey)); !errors.Is(err, ErrMalformedLeaf) {
			t.Fatalf("DecodeLogKeyHandoverBody of two equal keys = %v", err)
		}
	})
	t.Run("key_does_not_parse_refused", func(t *testing.T) {
		junk := []byte("not a key")
		truncated := body.NewKey[:len(body.NewKey)-1]
		for name, keys := range map[string][2][]byte{
			"old_junk":      {junk, body.NewKey},
			"new_junk":      {body.OldKey, junk},
			"old_empty":     {nil, body.NewKey},
			"new_empty":     {body.OldKey, nil},
			"new_truncated": {body.OldKey, truncated},
			"new_trailing":  {body.OldKey, append(bytes.Clone(body.NewKey), 0)},
		} {
			b := LogKeyHandoverBody{BundleVersion: 2, OldKey: keys[0], NewKey: keys[1]}
			if _, err := b.Encode(); !errors.Is(err, ErrMalformedLeaf) {
				t.Fatalf("%s: Encode = %v", name, err)
			}
			if _, err := DecodeLogKeyHandoverBody(raw(2, keys[0], keys[1])); !errors.Is(err, ErrMalformedLeaf) {
				t.Fatalf("%s: DecodeLogKeyHandoverBody = %v", name, err)
			}
		}
	})
	// refusedAs requires the encoder and the decoder to refuse old and next
	// as ErrMalformedLeaf naming want.
	refusedAs := func(t *testing.T, old, next []byte, want string) {
		t.Helper()
		b := LogKeyHandoverBody{BundleVersion: 2, OldKey: old, NewKey: next}
		if _, err := b.Encode(); !errors.Is(err, ErrMalformedLeaf) || !strings.Contains(err.Error(), want) {
			t.Fatalf("Encode = %v, want ErrMalformedLeaf naming %q", err, want)
		}
		if _, err := DecodeLogKeyHandoverBody(raw(2, old, next)); !errors.Is(err, ErrMalformedLeaf) || !strings.Contains(err.Error(), want) {
			t.Fatalf("DecodeLogKeyHandoverBody = %v, want ErrMalformedLeaf naming %q", err, want)
		}
	}
	t.Run("non_canonical_key_refused", func(t *testing.T) {
		padded, _ := paddedRSAKey(t)
		refusedAs(t, padded, body.NewKey, "not canonically encoded")
		refusedAs(t, body.OldKey, padded, "not canonically encoded")
	})
	t.Run("certificate_as_key_refused", func(t *testing.T) {
		c := leafCert(t, certSigner(t), 1).Marshal()
		refusedAs(t, c, body.NewKey, "certificate")
		refusedAs(t, body.OldKey, c, "certificate")
	})
	t.Run("two_encodings_of_one_key_refused", func(t *testing.T) {
		padded, pub := paddedRSAKey(t)
		refusedAs(t, pub.Marshal(), padded, "not canonically encoded")
		refusedAs(t, padded, pub.Marshal(), "not canonically encoded")
	})
	t.Run("short_or_trailing_bytes_refused", func(t *testing.T) {
		for n := range len(leaf.Body) {
			if _, err := DecodeLogKeyHandoverBody(leaf.Body[:n]); !errors.Is(err, ErrMalformedLeaf) {
				t.Fatalf("DecodeLogKeyHandoverBody of the first %d bytes = %v", n, err)
			}
		}
		for _, tail := range [][]byte{{0}, body.NewKey} {
			if _, err := DecodeLogKeyHandoverBody(append(bytes.Clone(leaf.Body), tail...)); !errors.Is(err, ErrMalformedLeaf) {
				t.Fatalf("DecodeLogKeyHandoverBody with %d trailing bytes = %v", len(tail), err)
			}
		}
	})
	t.Run("kind_name", func(t *testing.T) {
		if KindLogKeyHandover != 17 || KindLogKeyHandover.String() != "log_key_handover" || !KindLogKeyHandover.valid() {
			t.Fatalf("KindLogKeyHandover = %d %q valid %t", KindLogKeyHandover, KindLogKeyHandover, KindLogKeyHandover.valid())
		}
		refusal, err := (&RefusalBody{Reason: ReasonMalformed, Detail: "x"}).Encode()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := DecodeLeaf(EncodeLeaf(Leaf{Kind: KindLogKeyHandover, Body: refusal})); !errors.Is(err, ErrMalformedLeaf) {
			t.Fatalf("DecodeLeaf accepted a kind-17 leaf with a refusal body: %v", err)
		}
	})
}
