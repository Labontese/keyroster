// Package tlog is keyroster's tamper-evident audit log format: leaf
// encoding, the RFC 6962 Merkle tree state (github.com/transparency-dev/merkle,
// D-15) and C2SP checkpoints signed with golang.org/x/mod/sumdb/note.
//
// Every leaf is self-describing and domain-separated:
//
//	uint8-length-prefixed "keyroster/log-leaf/v1"
//	uint64 index        position in the log, 0-based
//	uint64 time         microseconds since the Unix epoch
//	uint8  kind
//	uint24-length-prefixed body (kind-specific, see the *Body types)
//
// Decoding is strict: unknown kinds, short or trailing bytes and bodies
// that do not decode canonically are refused, so decode-then-encode
// reproduces the input exactly.
package tlog

import (
	"bytes"
	"errors"
	"fmt"

	"golang.org/x/crypto/cryptobyte"
	"golang.org/x/crypto/ssh"

	"github.com/Labontese/keyroster/internal/wire"
)

// LeafDomain is the domain tag at the start of every leaf (v1).
const LeafDomain = "keyroster/log-leaf/v1"

// ErrMalformedLeaf reports leaf bytes that do not decode strictly.
var ErrMalformedLeaf = errors.New("tlog: malformed leaf")

// Kind is the type of a leaf.
type Kind uint8

// Leaf kinds of format v1. Kinds 1 to 6 are Phase 1's (plan 01-07 emits
// CAInit and BundleInstall). Kinds 7 and 8 joined format v1 in Phase 2:
// DirectoryInstall records an admin-signed directory the signer installed,
// LoginIssue a certificate issued on a passkey login. Kinds 9 and 10 joined
// format v1 in Phase 3: Revoke records an admin-authorized revocation and
// the entries it resolved to, KRLPublish a KRL version the signer published
// with its ops-key-signed manifest. Kind 15 joined format v1 in Phase 3
// too (03-06b), before kinds 11 to 14 exist: RevocationRecovery records
// the revocations a signer restore lost, imported in one admin-signed
// recovery. Kind 16 joined format v1 in Phase 3 (03-08c), next after 15:
// HostForget records an admin-signed forget of one enrolled agent, which
// the signer authorized before keyroster-server deleted it. Kind 11
// joined format v1 in Phase 3 (03-09): HostIssue records a host
// certificate issued to a host agent by proof of possession. Kind 12
// joined format v1 in Phase 3 (03-10): ProbeIssue records a probe
// certificate issued to a host agent by proof of possession, and for a
// negative probe the revocation of its own serial. Kind 13 joined format
// v1 in Phase 3 (03-11): MachineIssue records a machine certificate issued
// by proof of possession of the machine's key. Kind 14 joined format v1 in
// Phase 3 (03-12), taking its reserved number: CAGeneration records a CA
// key generation that keyroster-signer ca-rotate prepare created. Kind 17
// joined format v1 in Phase 3 (03-13b), next after 16: LogKeyHandover is
// the new log key's first entry, right after the bundle_install entry that
// changes the log key.
// A reader that has no check for a kind must refuse it, never
// skip it (audit verify does). docs/format-registry.md allocates the
// numbers; TestFormatRegistry fails when it and these constants disagree.
const (
	KindIssue            Kind = 1
	KindRefusal          Kind = 2
	KindRefusalSummary   Kind = 3
	KindClockRegression  Kind = 4
	KindCAInit           Kind = 5
	KindBundleInstall    Kind = 6
	KindDirectoryInstall Kind = 7
	KindLoginIssue       Kind = 8
	KindRevoke           Kind = 9
	KindKRLPublish       Kind = 10
	// KindHostIssue (03-09) takes its reserved number.
	KindHostIssue Kind = 11
	// KindProbeIssue (03-10) takes its reserved number.
	KindProbeIssue Kind = 12
	// KindMachineIssue (03-11) takes its reserved number.
	KindMachineIssue Kind = 13
	// KindCAGeneration (03-12) takes its reserved number: a CA key
	// generation recorded by ca-rotate prepare (CAGenerationBody).
	KindCAGeneration Kind = 14
	// 15 (03-06b) was the first free number: 11 to 14 belonged to 03-09
	// to 03-12.
	KindRevocationRecovery Kind = 15
	// 16 (03-08c) comes after 15.
	KindHostForget Kind = 16
	// KindLogKeyHandover (03-13b) comes after 16: the handover of a
	// log-key change (LogKeyHandoverBody).
	KindLogKeyHandover Kind = 17
)

// String returns the kind name used in exports and reports.
func (k Kind) String() string {
	switch k {
	case KindIssue:
		return "issue"
	case KindRefusal:
		return "refusal"
	case KindRefusalSummary:
		return "refusal_summary"
	case KindClockRegression:
		return "clock_regression"
	case KindCAInit:
		return "ca_init"
	case KindBundleInstall:
		return "bundle_install"
	case KindDirectoryInstall:
		return "directory_install"
	case KindLoginIssue:
		return "login_issue"
	case KindRevoke:
		return "revoke"
	case KindKRLPublish:
		return "krl_publish"
	case KindHostIssue:
		return "host_issue"
	case KindProbeIssue:
		return "probe_issue"
	case KindMachineIssue:
		return "machine_issue"
	case KindCAGeneration:
		return "ca_generation"
	case KindRevocationRecovery:
		return "revocation_recovery"
	case KindHostForget:
		return "host_forget"
	case KindLogKeyHandover:
		return "log_key_handover"
	default:
		return fmt.Sprintf("unknown(%d)", uint8(k))
	}
}

// valid reports whether k is a kind of format v1. It is an explicit set:
// 1 to 17 (kind 14 since 03-12, 17 since 03-13b).
func (k Kind) valid() bool {
	return (k >= KindIssue && k <= KindCAGeneration) || k == KindRevocationRecovery || k == KindHostForget || k == KindLogKeyHandover
}

// Size limits enforced by the encoders and the strict decoders.
const (
	maxBody        = 1<<24 - 1
	MaxDetail      = 256
	MaxKeyID       = 1024
	MaxCert        = 64 << 10
	MaxCAInitKeys  = 16
	maxCAInitField = 8 << 10
	MaxDocument    = 1 << 20
	maxCounts      = 256
	MaxSigs        = 64 << 10
	MaxRequest     = 64 << 10
	// MaxRevokedEntries bounds the entries one revoke leaf records.
	MaxRevokedEntries = 4096
	// MaxManifest and MaxManifestSig bound a krl_publish leaf's manifest
	// and its armored signature (equal to krl.MaxManifest and
	// krl.MaxManifestSig, which a test in internal/krl asserts).
	MaxManifest    = 4 << 10
	MaxManifestSig = 16 << 10
	// MaxRecoveryBody bounds a revocation_recovery leaf's whole body, so
	// that the export line of the largest one stays below audit's 16 MiB
	// line limit, and MaxRecoveryEntries the entries it records (equal
	// to krl.MaxRecoveryEntries, which a test here asserts): the most
	// entries of minRecoveredEntry bytes that fit in MaxRecoveryBody, so
	// the body cap binds first (PR #69 review, D-R1).
	MaxRecoveryBody    = 11 << 20
	MaxRecoveryEntries = MaxRecoveryBody / minRecoveredEntry
	// minRecoveredEntry is the size of the smallest entry a body holds: a
	// kind byte, three uint16 length prefixes with one byte of CA key or
	// key (every kind needs one), a serial and a valid_before.
	minRecoveredEntry = 1 + 2 + 1 + 8 + 2 + 2 + 8
)

// Leaf is one log entry.
type Leaf struct {
	Index      uint64
	TimeMicros uint64
	Kind       Kind
	Body       []byte
}

// EncodeLeaf encodes l. It returns nil for an unknown kind or an oversize
// body; MarshalLeaf reports why.
func EncodeLeaf(l Leaf) []byte {
	out, err := MarshalLeaf(l)
	if err != nil {
		return nil
	}
	return out
}

// MarshalLeaf encodes l and reports an invalid kind or an oversize body.
func MarshalLeaf(l Leaf) ([]byte, error) {
	if !l.Kind.valid() {
		return nil, fmt.Errorf("%w: unknown kind %d", ErrMalformedLeaf, l.Kind)
	}
	if len(l.Body) > maxBody {
		return nil, fmt.Errorf("%w: body too large", ErrMalformedLeaf)
	}
	var b cryptobyte.Builder
	b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes([]byte(LeafDomain)) })
	b.AddUint64(l.Index)
	b.AddUint64(l.TimeMicros)
	b.AddUint8(uint8(l.Kind))
	b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(l.Body) })
	return b.Bytes()
}

// DecodeLeaf decodes a leaf strictly, including its kind-specific body.
func DecodeLeaf(data []byte) (Leaf, error) {
	s := cryptobyte.String(data)
	var (
		l    Leaf
		tag  cryptobyte.String
		kind uint8
		body cryptobyte.String
	)
	if !s.ReadUint8LengthPrefixed(&tag) || string(tag) != LeafDomain ||
		!s.ReadUint64(&l.Index) || !s.ReadUint64(&l.TimeMicros) ||
		!s.ReadUint8(&kind) || !s.ReadUint24LengthPrefixed(&body) || !s.Empty() {
		return Leaf{}, ErrMalformedLeaf
	}
	l.Kind = Kind(kind)
	l.Body = append([]byte(nil), body...)
	if err := checkBody(l.Kind, l.Body); err != nil {
		return Leaf{}, err
	}
	return l, nil
}

// checkBody decodes body as kind's body type.
func checkBody(k Kind, body []byte) error {
	var err error
	switch k {
	case KindIssue:
		_, err = DecodeIssueBody(body)
	case KindRefusal:
		_, err = DecodeRefusalBody(body)
	case KindRefusalSummary:
		_, err = DecodeRefusalSummaryBody(body)
	case KindClockRegression:
		_, err = DecodeClockRegressionBody(body)
	case KindCAInit:
		_, err = DecodeCAInitBody(body)
	case KindBundleInstall:
		_, err = DecodeBundleInstallBody(body)
	case KindDirectoryInstall:
		_, err = DecodeDirectoryInstallBody(body)
	case KindLoginIssue:
		_, err = DecodeLoginIssueBody(body)
	case KindRevoke:
		_, err = DecodeRevokeBody(body)
	case KindKRLPublish:
		_, err = DecodeKRLPublishBody(body)
	case KindRevocationRecovery:
		_, err = DecodeRecoveryBody(body)
	case KindHostForget:
		_, err = DecodeHostForgetBody(body)
	case KindHostIssue:
		_, err = DecodeHostIssueBody(body)
	case KindProbeIssue:
		_, err = DecodeProbeIssueBody(body)
	case KindMachineIssue:
		_, err = DecodeMachineIssueBody(body)
	case KindCAGeneration:
		_, err = DecodeCAGenerationBody(body)
	case KindLogKeyHandover:
		_, err = DecodeLogKeyHandoverBody(body)
	default:
		err = fmt.Errorf("%w: unknown kind %d", ErrMalformedLeaf, k)
	}
	return err
}

// IssueBody records one issued certificate: the full signed certificate in
// SSH wire format (so audit verify can re-check its CA signature), the
// request digest, the evidence presented and the policy version applied.
type IssueBody struct {
	CARole        uint8 // wire.CARole
	Serial        uint64
	PolicyVersion uint64
	RequestDigest [32]byte
	Evidence      []wire.Evidence
	Cert          []byte
	KeyID         string
}

// Encode encodes the body.
func (b *IssueBody) Encode() ([]byte, error) {
	if len(b.Evidence) > wire.MaxEvidence || len(b.Cert) == 0 || len(b.Cert) > MaxCert ||
		len(b.KeyID) == 0 || len(b.KeyID) > MaxKeyID {
		return nil, fmt.Errorf("%w: issue body size", ErrMalformedLeaf)
	}
	for _, e := range b.Evidence {
		if len(e.Type) == 0 || len(e.Type) > wire.MaxEvidenceType || len(e.Blob) > wire.MaxEvidenceBlob {
			return nil, fmt.Errorf("%w: evidence size", ErrMalformedLeaf)
		}
	}
	var c cryptobyte.Builder
	c.AddUint8(b.CARole)
	c.AddUint64(b.Serial)
	c.AddUint64(b.PolicyVersion)
	c.AddBytes(b.RequestDigest[:])
	c.AddUint24LengthPrefixed(func(c *cryptobyte.Builder) {
		for _, e := range b.Evidence {
			add16(c, []byte(e.Type))
			add16(c, e.Blob)
		}
	})
	c.AddUint24LengthPrefixed(func(c *cryptobyte.Builder) { c.AddBytes(b.Cert) })
	add16(&c, []byte(b.KeyID))
	return c.Bytes()
}

// DecodeIssueBody decodes an issue body strictly.
func DecodeIssueBody(data []byte) (*IssueBody, error) {
	s := cryptobyte.String(data)
	var (
		b        IssueBody
		digest   []byte
		evidence cryptobyte.String
		certB    cryptobyte.String
		keyID    []byte
	)
	if !s.ReadUint8(&b.CARole) || !s.ReadUint64(&b.Serial) || !s.ReadUint64(&b.PolicyVersion) ||
		!s.ReadBytes(&digest, 32) || !s.ReadUint24LengthPrefixed(&evidence) ||
		!s.ReadUint24LengthPrefixed(&certB) || !read16(&s, &keyID, MaxKeyID) || !s.Empty() {
		return nil, ErrMalformedLeaf
	}
	copy(b.RequestDigest[:], digest)
	for !evidence.Empty() {
		if len(b.Evidence) == wire.MaxEvidence {
			return nil, fmt.Errorf("%w: too many evidence items", ErrMalformedLeaf)
		}
		var typ, blob []byte
		if !read16(&evidence, &typ, wire.MaxEvidenceType) || len(typ) == 0 ||
			!read16(&evidence, &blob, wire.MaxEvidenceBlob) {
			return nil, ErrMalformedLeaf
		}
		b.Evidence = append(b.Evidence, wire.Evidence{Type: string(typ), Blob: blob})
	}
	if len(certB) == 0 || len(certB) > MaxCert || len(keyID) == 0 {
		return nil, ErrMalformedLeaf
	}
	b.Cert = append([]byte(nil), certB...)
	b.KeyID = string(keyID)
	return &b, nil
}

// PeerUnknown is the PeerUID recorded when the kernel did not report the
// peer's credentials ((uid_t)-1, "no user" on Linux).
const PeerUnknown = ^uint32(0)

// Refusal reason codes (D-14). The code names the class of the refusal; the
// refusal leaf's Detail carries the signer's specific reason string.
const (
	ReasonPeerNotAllowed      uint8 = 1
	ReasonMalformed           uint8 = 2
	ReasonCANotConfigured     uint8 = 3
	ReasonBadPrincipal        uint8 = 4
	ReasonBadSubjectKey       uint8 = 5
	ReasonTTLExceeded         uint8 = 6
	ReasonStaleRequest        uint8 = 7
	ReasonDuplicateRequest    uint8 = 8
	ReasonClockRegression     uint8 = 9
	ReasonBadSubject          uint8 = 10
	ReasonExtensionNotAllowed uint8 = 11
	ReasonUnavailable         uint8 = 12
	ReasonInternal            uint8 = 13
	ReasonOverloaded          uint8 = 14
	ReasonUnauthorized        uint8 = 15
	maxReason                       = ReasonUnauthorized
)

var reasonNames = [...]string{
	ReasonPeerNotAllowed:      "peer_not_allowed",
	ReasonMalformed:           "malformed",
	ReasonCANotConfigured:     "ca_not_configured",
	ReasonBadPrincipal:        "bad_principal",
	ReasonBadSubjectKey:       "bad_subject_key",
	ReasonTTLExceeded:         "ttl_exceeded",
	ReasonStaleRequest:        "stale_request",
	ReasonDuplicateRequest:    "duplicate_request",
	ReasonClockRegression:     "clock_regression",
	ReasonBadSubject:          "bad_subject",
	ReasonExtensionNotAllowed: "extension_not_allowed",
	ReasonUnavailable:         "unavailable",
	ReasonInternal:            "internal",
	ReasonOverloaded:          "overloaded",
	ReasonUnauthorized:        "unauthorized",
}

// ReasonName returns the name of a refusal reason code.
func ReasonName(r uint8) string {
	if r == 0 || r > maxReason {
		return fmt.Sprintf("unknown(%d)", r)
	}
	return reasonNames[r]
}

// ValidReason reports whether r is a defined reason code.
func ValidReason(r uint8) bool { return r >= 1 && r <= maxReason }

// RefusalBody records one refused request. RequestDigest is zero when the
// request was never decoded (peer-credential and framing refusals).
type RefusalBody struct {
	RequestDigest [32]byte
	PeerUID       uint32
	Reason        uint8
	Detail        string
}

// Encode encodes the body.
func (b *RefusalBody) Encode() ([]byte, error) {
	if !ValidReason(b.Reason) || len(b.Detail) > MaxDetail {
		return nil, fmt.Errorf("%w: refusal body", ErrMalformedLeaf)
	}
	var c cryptobyte.Builder
	c.AddBytes(b.RequestDigest[:])
	c.AddUint32(b.PeerUID)
	c.AddUint8(b.Reason)
	add16(&c, []byte(b.Detail))
	return c.Bytes()
}

// DecodeRefusalBody decodes a refusal body strictly.
func DecodeRefusalBody(data []byte) (*RefusalBody, error) {
	s := cryptobyte.String(data)
	var (
		b      RefusalBody
		digest []byte
		detail []byte
	)
	if !s.ReadBytes(&digest, 32) || !s.ReadUint32(&b.PeerUID) || !s.ReadUint8(&b.Reason) ||
		!read16(&s, &detail, MaxDetail) || !s.Empty() || !ValidReason(b.Reason) {
		return nil, ErrMalformedLeaf
	}
	copy(b.RequestDigest[:], digest)
	b.Detail = string(detail)
	return &b, nil
}

// ReasonCount is the number of suppressed refusals with one reason.
type ReasonCount struct {
	Reason uint8
	Count  uint64
}

// RefusalSummaryBody counts the refusals of one window that were not
// logged individually. Counts are ordered by strictly increasing reason and
// every count is above zero, so the encoding is canonical.
type RefusalSummaryBody struct {
	WindowStartMicros uint64
	WindowEndMicros   uint64
	Counts            []ReasonCount
}

// Total returns the sum of all counts.
func (b *RefusalSummaryBody) Total() uint64 {
	var n uint64
	for _, c := range b.Counts {
		n += c.Count
	}
	return n
}

func (b *RefusalSummaryBody) check() error {
	if b.WindowEndMicros < b.WindowStartMicros || len(b.Counts) == 0 || len(b.Counts) > maxCounts {
		return fmt.Errorf("%w: refusal summary", ErrMalformedLeaf)
	}
	var prev uint8
	for _, c := range b.Counts {
		if !ValidReason(c.Reason) || c.Reason <= prev || c.Count == 0 {
			return fmt.Errorf("%w: refusal summary counts", ErrMalformedLeaf)
		}
		prev = c.Reason
	}
	return nil
}

// Encode encodes the body.
func (b *RefusalSummaryBody) Encode() ([]byte, error) {
	if err := b.check(); err != nil {
		return nil, err
	}
	var c cryptobyte.Builder
	c.AddUint64(b.WindowStartMicros)
	c.AddUint64(b.WindowEndMicros)
	c.AddUint16LengthPrefixed(func(c *cryptobyte.Builder) {
		for _, rc := range b.Counts {
			c.AddUint8(rc.Reason)
			c.AddUint64(rc.Count)
		}
	})
	return c.Bytes()
}

// DecodeRefusalSummaryBody decodes a refusal summary body strictly.
func DecodeRefusalSummaryBody(data []byte) (*RefusalSummaryBody, error) {
	s := cryptobyte.String(data)
	var (
		b      RefusalSummaryBody
		counts cryptobyte.String
	)
	if !s.ReadUint64(&b.WindowStartMicros) || !s.ReadUint64(&b.WindowEndMicros) ||
		!s.ReadUint16LengthPrefixed(&counts) || !s.Empty() {
		return nil, ErrMalformedLeaf
	}
	for !counts.Empty() {
		if len(b.Counts) == maxCounts {
			return nil, ErrMalformedLeaf
		}
		var rc ReasonCount
		if !counts.ReadUint8(&rc.Reason) || !counts.ReadUint64(&rc.Count) {
			return nil, ErrMalformedLeaf
		}
		b.Counts = append(b.Counts, rc)
	}
	if err := b.check(); err != nil {
		return nil, err
	}
	return &b, nil
}

// ClockRegressionBody records the start of a clock-regression episode: the
// wall clock read below the serial high-water mark (CA-03).
type ClockRegressionBody struct {
	NowMicros       uint64
	HighWaterMicros uint64
}

// Encode encodes the body.
func (b *ClockRegressionBody) Encode() ([]byte, error) {
	var c cryptobyte.Builder
	c.AddUint64(b.NowMicros)
	c.AddUint64(b.HighWaterMicros)
	return c.Bytes()
}

// DecodeClockRegressionBody decodes a clock-regression body strictly.
func DecodeClockRegressionBody(data []byte) (*ClockRegressionBody, error) {
	s := cryptobyte.String(data)
	var b ClockRegressionBody
	if !s.ReadUint64(&b.NowMicros) || !s.ReadUint64(&b.HighWaterMicros) || !s.Empty() {
		return nil, ErrMalformedLeaf
	}
	return &b, nil
}

// CAInitKey is one key created or adopted at CA initialization.
type CAInitKey struct {
	Role      string
	PublicKey []byte // SSH wire format
	Alg       string
	Custody   string
}

// CAInitBody records the keys of a CA initialization (emitted by 01-07).
type CAInitBody struct {
	Keys []CAInitKey
}

// Encode encodes the body.
func (b *CAInitBody) Encode() ([]byte, error) {
	if len(b.Keys) == 0 || len(b.Keys) > MaxCAInitKeys {
		return nil, fmt.Errorf("%w: ca_init keys", ErrMalformedLeaf)
	}
	for _, k := range b.Keys {
		if k.Role == "" || len(k.PublicKey) == 0 || k.Alg == "" || k.Custody == "" ||
			len(k.Role) > maxCAInitField || len(k.PublicKey) > maxCAInitField ||
			len(k.Alg) > maxCAInitField || len(k.Custody) > maxCAInitField {
			return nil, fmt.Errorf("%w: ca_init key fields", ErrMalformedLeaf)
		}
	}
	var c cryptobyte.Builder
	c.AddUint24LengthPrefixed(func(c *cryptobyte.Builder) {
		for _, k := range b.Keys {
			add16(c, []byte(k.Role))
			add16(c, k.PublicKey)
			add16(c, []byte(k.Alg))
			add16(c, []byte(k.Custody))
		}
	})
	return c.Bytes()
}

// DecodeCAInitBody decodes a CA-init body strictly.
func DecodeCAInitBody(data []byte) (*CAInitBody, error) {
	s := cryptobyte.String(data)
	var (
		b    CAInitBody
		keys cryptobyte.String
	)
	if !s.ReadUint24LengthPrefixed(&keys) || !s.Empty() {
		return nil, ErrMalformedLeaf
	}
	for !keys.Empty() {
		if len(b.Keys) == MaxCAInitKeys {
			return nil, ErrMalformedLeaf
		}
		var role, pub, alg, custody []byte
		if !read16(&keys, &role, maxCAInitField) || !read16(&keys, &pub, maxCAInitField) ||
			!read16(&keys, &alg, maxCAInitField) || !read16(&keys, &custody, maxCAInitField) ||
			len(role) == 0 || len(pub) == 0 || len(alg) == 0 || len(custody) == 0 {
			return nil, ErrMalformedLeaf
		}
		b.Keys = append(b.Keys, CAInitKey{Role: string(role), PublicKey: pub, Alg: string(alg), Custody: string(custody)})
	}
	if len(b.Keys) == 0 {
		return nil, ErrMalformedLeaf
	}
	return &b, nil
}

// CAGenerationBody records a CA key generation (03-12): generation
// (at least 2; generation 1 of every role is the ca_init entry's key) of
// role, with its public key in SSH wire format, algorithm and custody.
type CAGenerationBody struct {
	Role       string
	Generation uint32
	PublicKey  []byte // SSH wire format
	Alg        string
	Custody    string
}

func (b *CAGenerationBody) check() error {
	if b.Role == "" || len(b.PublicKey) == 0 || b.Alg == "" || b.Custody == "" ||
		len(b.Role) > maxCAInitField || len(b.PublicKey) > maxCAInitField ||
		len(b.Alg) > maxCAInitField || len(b.Custody) > maxCAInitField || b.Generation < 2 {
		return fmt.Errorf("%w: ca_generation fields", ErrMalformedLeaf)
	}
	return nil
}

// Encode encodes the body: the role, the generation (uint32), the public
// key, the algorithm and the custody, each string uint16-length-prefixed.
func (b *CAGenerationBody) Encode() ([]byte, error) {
	if err := b.check(); err != nil {
		return nil, err
	}
	var c cryptobyte.Builder
	add16(&c, []byte(b.Role))
	c.AddUint32(b.Generation)
	add16(&c, b.PublicKey)
	add16(&c, []byte(b.Alg))
	add16(&c, []byte(b.Custody))
	return c.Bytes()
}

// DecodeCAGenerationBody decodes a ca_generation body strictly.
func DecodeCAGenerationBody(data []byte) (*CAGenerationBody, error) {
	s := cryptobyte.String(data)
	var (
		b                       CAGenerationBody
		role, pub, alg, custody []byte
	)
	if !read16(&s, &role, maxCAInitField) || !s.ReadUint32(&b.Generation) || !read16(&s, &pub, maxCAInitField) ||
		!read16(&s, &alg, maxCAInitField) || !read16(&s, &custody, maxCAInitField) || !s.Empty() {
		return nil, ErrMalformedLeaf
	}
	b.Role, b.PublicKey, b.Alg, b.Custody = string(role), pub, string(alg), string(custody)
	if err := b.check(); err != nil {
		return nil, ErrMalformedLeaf
	}
	return &b, nil
}

// LogKeyHandoverBody records the handover of a log-key change (kind 17,
// 03-13b): the version of the trust bundle whose install changed the log
// key, and the log key in force before it and the one it installs, each
// in SSH wire format. Each key is the canonical encoding of a plain public
// key, no certificate, so two equal keys are equal bytes; the two differ.
type LogKeyHandoverBody struct {
	BundleVersion uint64
	OldKey        []byte
	NewKey        []byte
}

func (b *LogKeyHandoverBody) check() error {
	for _, raw := range [][]byte{b.OldKey, b.NewKey} {
		if len(raw) == 0 || len(raw) > maxCAInitField {
			return fmt.Errorf("%w: log_key_handover key size", ErrMalformedLeaf)
		}
		pub, err := ssh.ParsePublicKey(raw)
		if err != nil {
			return fmt.Errorf("%w: a log_key_handover key does not parse: %w", ErrMalformedLeaf, err)
		}
		if _, ok := pub.(*ssh.Certificate); ok {
			return fmt.Errorf("%w: a log_key_handover key is a certificate", ErrMalformedLeaf)
		}
		if !bytes.Equal(pub.Marshal(), raw) {
			return fmt.Errorf("%w: a log_key_handover key is not canonically encoded", ErrMalformedLeaf)
		}
	}
	if bytes.Equal(b.OldKey, b.NewKey) {
		return fmt.Errorf("%w: the old and the new log key of a log_key_handover are equal", ErrMalformedLeaf)
	}
	return nil
}

// Encode encodes the body: the bundle version (uint64), then the old and
// the new key, each uint16-length-prefixed.
func (b *LogKeyHandoverBody) Encode() ([]byte, error) {
	if err := b.check(); err != nil {
		return nil, err
	}
	var c cryptobyte.Builder
	c.AddUint64(b.BundleVersion)
	add16(&c, b.OldKey)
	add16(&c, b.NewKey)
	return c.Bytes()
}

// DecodeLogKeyHandoverBody decodes a log_key_handover body strictly. Every
// error wraps ErrMalformedLeaf.
func DecodeLogKeyHandoverBody(data []byte) (*LogKeyHandoverBody, error) {
	s := cryptobyte.String(data)
	var b LogKeyHandoverBody
	if !s.ReadUint64(&b.BundleVersion) || !read16(&s, &b.OldKey, maxCAInitField) ||
		!read16(&s, &b.NewKey, maxCAInitField) || !s.Empty() {
		return nil, ErrMalformedLeaf
	}
	if err := b.check(); err != nil {
		return nil, err
	}
	return &b, nil
}

// BundleInstallBody records an installed trust bundle and policy with
// their full documents and signatures, so an export is self-contained for a
// root-anchored verification (emitted by 01-07, verified by 01-08).
type BundleInstallBody struct {
	BundleVersion uint64
	Bundle        []byte
	BundleSigs    []byte
	Policy        []byte
	PolicySigs    []byte
}

// Encode encodes the body.
func (b *BundleInstallBody) Encode() ([]byte, error) {
	for _, d := range [][]byte{b.Bundle, b.BundleSigs, b.Policy, b.PolicySigs} {
		if len(d) == 0 || len(d) > MaxDocument {
			return nil, fmt.Errorf("%w: bundle_install document size", ErrMalformedLeaf)
		}
	}
	var c cryptobyte.Builder
	c.AddUint64(b.BundleVersion)
	for _, d := range [][]byte{b.Bundle, b.BundleSigs, b.Policy, b.PolicySigs} {
		c.AddUint24LengthPrefixed(func(c *cryptobyte.Builder) { c.AddBytes(d) })
	}
	return c.Bytes()
}

// DecodeBundleInstallBody decodes a bundle-install body strictly.
func DecodeBundleInstallBody(data []byte) (*BundleInstallBody, error) {
	s := cryptobyte.String(data)
	var b BundleInstallBody
	if !s.ReadUint64(&b.BundleVersion) {
		return nil, ErrMalformedLeaf
	}
	for _, out := range []*[]byte{&b.Bundle, &b.BundleSigs, &b.Policy, &b.PolicySigs} {
		var d cryptobyte.String
		if !s.ReadUint24LengthPrefixed(&d) || len(d) == 0 || len(d) > MaxDocument {
			return nil, ErrMalformedLeaf
		}
		*out = append([]byte(nil), d...)
	}
	if !s.Empty() {
		return nil, ErrMalformedLeaf
	}
	return &b, nil
}

// DirectoryInstallBody records an admin-signed directory version the
// signer installed (kind 7): its version, the policy version it was
// verified under, its canonical bytes (at most MaxDocument) and the admins'
// SSHSIG signatures (at most MaxSigs), so an export is self-contained for
// re-verifying the directory chain and its quorum.
type DirectoryInstallBody struct {
	Version       uint64
	PolicyVersion uint64
	Directory     []byte
	Sigs          []byte
}

func (b *DirectoryInstallBody) check() error {
	if len(b.Directory) == 0 || len(b.Directory) > MaxDocument || len(b.Sigs) == 0 || len(b.Sigs) > MaxSigs {
		return fmt.Errorf("%w: directory_install document size", ErrMalformedLeaf)
	}
	return nil
}

// Encode encodes the body.
func (b *DirectoryInstallBody) Encode() ([]byte, error) {
	if err := b.check(); err != nil {
		return nil, err
	}
	var c cryptobyte.Builder
	c.AddUint64(b.Version)
	c.AddUint64(b.PolicyVersion)
	c.AddUint24LengthPrefixed(func(c *cryptobyte.Builder) { c.AddBytes(b.Directory) })
	c.AddUint24LengthPrefixed(func(c *cryptobyte.Builder) { c.AddBytes(b.Sigs) })
	return c.Bytes()
}

// DecodeDirectoryInstallBody decodes a directory-install body strictly.
// Every error wraps ErrMalformedLeaf.
func DecodeDirectoryInstallBody(data []byte) (*DirectoryInstallBody, error) {
	s := cryptobyte.String(data)
	var (
		b         DirectoryInstallBody
		doc, sigs cryptobyte.String
	)
	if !s.ReadUint64(&b.Version) || !s.ReadUint64(&b.PolicyVersion) ||
		!s.ReadUint24LengthPrefixed(&doc) || !s.ReadUint24LengthPrefixed(&sigs) || !s.Empty() {
		return nil, ErrMalformedLeaf
	}
	b.Directory = append([]byte(nil), doc...)
	b.Sigs = append([]byte(nil), sigs...)
	if err := b.check(); err != nil {
		return nil, err
	}
	return &b, nil
}

// LoginIssueBody records one certificate issued on a passkey login (kind
// 8): the serial, the policy and directory versions the signer authorized
// it under, the login request's full signing bytes (at most MaxRequest),
// the evidence presented (the WebAuthn assertion over SHA-256 of those
// bytes), the full certificate and its key ID. With the request bytes, an
// auditor can re-check that the user's bound credential approved exactly
// this request.
type LoginIssueBody struct {
	Serial           uint64
	PolicyVersion    uint64
	DirectoryVersion uint64
	Request          []byte
	Evidence         []wire.Evidence
	Cert             []byte
	KeyID            string
}

func (b *LoginIssueBody) check() error {
	if len(b.Request) == 0 || len(b.Request) > MaxRequest || len(b.Evidence) > wire.MaxEvidence ||
		len(b.Cert) == 0 || len(b.Cert) > MaxCert || len(b.KeyID) == 0 || len(b.KeyID) > MaxKeyID {
		return fmt.Errorf("%w: login_issue body size", ErrMalformedLeaf)
	}
	for _, e := range b.Evidence {
		if len(e.Type) == 0 || len(e.Type) > wire.MaxEvidenceType || len(e.Blob) > wire.MaxEvidenceBlob {
			return fmt.Errorf("%w: evidence size", ErrMalformedLeaf)
		}
	}
	return nil
}

// Encode encodes the body.
func (b *LoginIssueBody) Encode() ([]byte, error) {
	if err := b.check(); err != nil {
		return nil, err
	}
	var c cryptobyte.Builder
	c.AddUint64(b.Serial)
	c.AddUint64(b.PolicyVersion)
	c.AddUint64(b.DirectoryVersion)
	c.AddUint24LengthPrefixed(func(c *cryptobyte.Builder) { c.AddBytes(b.Request) })
	c.AddUint24LengthPrefixed(func(c *cryptobyte.Builder) {
		for _, e := range b.Evidence {
			add16(c, []byte(e.Type))
			add16(c, e.Blob)
		}
	})
	c.AddUint24LengthPrefixed(func(c *cryptobyte.Builder) { c.AddBytes(b.Cert) })
	add16(&c, []byte(b.KeyID))
	return c.Bytes()
}

// DecodeLoginIssueBody decodes a login-issue body strictly. Every error
// wraps ErrMalformedLeaf.
func DecodeLoginIssueBody(data []byte) (*LoginIssueBody, error) {
	s := cryptobyte.String(data)
	var (
		b        LoginIssueBody
		request  cryptobyte.String
		evidence cryptobyte.String
		certB    cryptobyte.String
		keyID    []byte
	)
	if !s.ReadUint64(&b.Serial) || !s.ReadUint64(&b.PolicyVersion) || !s.ReadUint64(&b.DirectoryVersion) ||
		!s.ReadUint24LengthPrefixed(&request) || !s.ReadUint24LengthPrefixed(&evidence) ||
		!s.ReadUint24LengthPrefixed(&certB) || !read16(&s, &keyID, MaxKeyID) || !s.Empty() {
		return nil, ErrMalformedLeaf
	}
	for !evidence.Empty() {
		if len(b.Evidence) == wire.MaxEvidence {
			return nil, fmt.Errorf("%w: too many evidence items", ErrMalformedLeaf)
		}
		var typ, blob []byte
		if !read16(&evidence, &typ, wire.MaxEvidenceType) || len(typ) == 0 ||
			!read16(&evidence, &blob, wire.MaxEvidenceBlob) {
			return nil, ErrMalformedLeaf
		}
		b.Evidence = append(b.Evidence, wire.Evidence{Type: string(typ), Blob: blob})
	}
	b.Request = append([]byte(nil), request...)
	b.Cert = append([]byte(nil), certB...)
	b.KeyID = string(keyID)
	if err := b.check(); err != nil {
		return nil, err
	}
	return &b, nil
}

// HostIssueBody records one host certificate issued to a host agent by
// proof of possession (kind 11, 03-09): the serial, the policy and
// directory versions the signer issued it under, CapSeconds (min(2592000,
// the host max_ttl_seconds of the policy in force) at issuance, which is
// also the certificate's lifetime ValidBefore - (ValidAfter + 300), the
// signer's choice, Q-09-6), the request's full signing bytes (at most
// MaxRequest), the evidence presented (the host-pop/v1 SSHSIG by the host
// key over those bytes), the full certificate and its key ID. With them an
// auditor re-proves the issuance from the log alone.
type HostIssueBody struct {
	Serial           uint64
	PolicyVersion    uint64
	DirectoryVersion uint64
	CapSeconds       uint64
	Request          []byte
	Evidence         []wire.Evidence
	Cert             []byte
	KeyID            string
}

func (b *HostIssueBody) check() error {
	if len(b.Request) == 0 || len(b.Request) > MaxRequest || len(b.Evidence) > wire.MaxEvidence ||
		len(b.Cert) == 0 || len(b.Cert) > MaxCert || len(b.KeyID) == 0 || len(b.KeyID) > MaxKeyID {
		return fmt.Errorf("%w: host_issue body size", ErrMalformedLeaf)
	}
	for _, e := range b.Evidence {
		if len(e.Type) == 0 || len(e.Type) > wire.MaxEvidenceType || len(e.Blob) > wire.MaxEvidenceBlob {
			return fmt.Errorf("%w: evidence size", ErrMalformedLeaf)
		}
	}
	return nil
}

// Encode encodes the body: the serial, the policy and directory versions
// and CapSeconds (uint64 each), the request, the evidence and the
// certificate (uint24-length prefixed each) and the key ID (uint16).
func (b *HostIssueBody) Encode() ([]byte, error) {
	if err := b.check(); err != nil {
		return nil, err
	}
	var c cryptobyte.Builder
	c.AddUint64(b.Serial)
	c.AddUint64(b.PolicyVersion)
	c.AddUint64(b.DirectoryVersion)
	c.AddUint64(b.CapSeconds)
	c.AddUint24LengthPrefixed(func(c *cryptobyte.Builder) { c.AddBytes(b.Request) })
	c.AddUint24LengthPrefixed(func(c *cryptobyte.Builder) {
		for _, e := range b.Evidence {
			add16(c, []byte(e.Type))
			add16(c, e.Blob)
		}
	})
	c.AddUint24LengthPrefixed(func(c *cryptobyte.Builder) { c.AddBytes(b.Cert) })
	add16(&c, []byte(b.KeyID))
	return c.Bytes()
}

// DecodeHostIssueBody decodes a host_issue body strictly. Every error
// wraps ErrMalformedLeaf.
func DecodeHostIssueBody(data []byte) (*HostIssueBody, error) {
	s := cryptobyte.String(data)
	var (
		b        HostIssueBody
		request  cryptobyte.String
		evidence cryptobyte.String
		certB    cryptobyte.String
		keyID    []byte
	)
	if !s.ReadUint64(&b.Serial) || !s.ReadUint64(&b.PolicyVersion) || !s.ReadUint64(&b.DirectoryVersion) ||
		!s.ReadUint64(&b.CapSeconds) || !s.ReadUint24LengthPrefixed(&request) || !s.ReadUint24LengthPrefixed(&evidence) ||
		!s.ReadUint24LengthPrefixed(&certB) || !read16(&s, &keyID, MaxKeyID) || !s.Empty() {
		return nil, ErrMalformedLeaf
	}
	for !evidence.Empty() {
		if len(b.Evidence) == wire.MaxEvidence {
			return nil, fmt.Errorf("%w: too many evidence items", ErrMalformedLeaf)
		}
		var typ, blob []byte
		if !read16(&evidence, &typ, wire.MaxEvidenceType) || len(typ) == 0 ||
			!read16(&evidence, &blob, wire.MaxEvidenceBlob) {
			return nil, ErrMalformedLeaf
		}
		b.Evidence = append(b.Evidence, wire.Evidence{Type: string(typ), Blob: blob})
	}
	b.Request = append([]byte(nil), request...)
	b.Cert = append([]byte(nil), certB...)
	b.KeyID = string(keyID)
	if err := b.check(); err != nil {
		return nil, err
	}
	return &b, nil
}

// MachineIssueBody records one machine certificate issued by proof of
// possession of the machine's key (kind 13, 03-11): the serial, the policy
// and directory versions the signer issued it under, CapSeconds (the
// lifetime L the signer chose, min(the entry's max_ttl_seconds, every
// role's, the machine cap in force), which is also the certificate's
// lifetime ValidBefore - (ValidAfter + 300), Q-09-6), the request's full
// signing bytes (at most MaxRequest), the evidence presented (the
// machine-pop/v1 SSHSIG by the machine key over those bytes), the full
// certificate and its key ID. It has the layout of HostIssueBody but is
// its own type, so a confusion of the two kinds does not compile. With it
// an auditor re-proves the issuance from the log alone.
type MachineIssueBody struct {
	Serial           uint64
	PolicyVersion    uint64
	DirectoryVersion uint64
	CapSeconds       uint64
	Request          []byte
	Evidence         []wire.Evidence
	Cert             []byte
	KeyID            string
}

func (b *MachineIssueBody) check() error {
	if len(b.Request) == 0 || len(b.Request) > MaxRequest || len(b.Evidence) > wire.MaxEvidence ||
		len(b.Cert) == 0 || len(b.Cert) > MaxCert || len(b.KeyID) == 0 || len(b.KeyID) > MaxKeyID {
		return fmt.Errorf("%w: machine_issue body size", ErrMalformedLeaf)
	}
	for _, e := range b.Evidence {
		if len(e.Type) == 0 || len(e.Type) > wire.MaxEvidenceType || len(e.Blob) > wire.MaxEvidenceBlob {
			return fmt.Errorf("%w: evidence size", ErrMalformedLeaf)
		}
	}
	return nil
}

// Encode encodes the body: the serial, the policy and directory versions
// and CapSeconds (uint64 each), the request, the evidence and the
// certificate (uint24-length prefixed each) and the key ID (uint16).
func (b *MachineIssueBody) Encode() ([]byte, error) {
	if err := b.check(); err != nil {
		return nil, err
	}
	var c cryptobyte.Builder
	c.AddUint64(b.Serial)
	c.AddUint64(b.PolicyVersion)
	c.AddUint64(b.DirectoryVersion)
	c.AddUint64(b.CapSeconds)
	c.AddUint24LengthPrefixed(func(c *cryptobyte.Builder) { c.AddBytes(b.Request) })
	c.AddUint24LengthPrefixed(func(c *cryptobyte.Builder) {
		for _, e := range b.Evidence {
			add16(c, []byte(e.Type))
			add16(c, e.Blob)
		}
	})
	c.AddUint24LengthPrefixed(func(c *cryptobyte.Builder) { c.AddBytes(b.Cert) })
	add16(&c, []byte(b.KeyID))
	return c.Bytes()
}

// DecodeMachineIssueBody decodes a machine_issue body strictly. Every
// error wraps ErrMalformedLeaf.
func DecodeMachineIssueBody(data []byte) (*MachineIssueBody, error) {
	s := cryptobyte.String(data)
	var (
		b        MachineIssueBody
		request  cryptobyte.String
		evidence cryptobyte.String
		certB    cryptobyte.String
		keyID    []byte
	)
	if !s.ReadUint64(&b.Serial) || !s.ReadUint64(&b.PolicyVersion) || !s.ReadUint64(&b.DirectoryVersion) ||
		!s.ReadUint64(&b.CapSeconds) || !s.ReadUint24LengthPrefixed(&request) || !s.ReadUint24LengthPrefixed(&evidence) ||
		!s.ReadUint24LengthPrefixed(&certB) || !read16(&s, &keyID, MaxKeyID) || !s.Empty() {
		return nil, ErrMalformedLeaf
	}
	for !evidence.Empty() {
		if len(b.Evidence) == wire.MaxEvidence {
			return nil, fmt.Errorf("%w: too many evidence items", ErrMalformedLeaf)
		}
		var typ, blob []byte
		if !read16(&evidence, &typ, wire.MaxEvidenceType) || len(typ) == 0 ||
			!read16(&evidence, &blob, wire.MaxEvidenceBlob) {
			return nil, ErrMalformedLeaf
		}
		b.Evidence = append(b.Evidence, wire.Evidence{Type: string(typ), Blob: blob})
	}
	b.Request = append([]byte(nil), request...)
	b.Cert = append([]byte(nil), certB...)
	b.KeyID = string(keyID)
	if err := b.check(); err != nil {
		return nil, err
	}
	return &b, nil
}

// ProbeIssueBody records one probe certificate issued to a host agent by
// proof of possession (kind 12, 03-10): the serial, Negative (the request
// asked for the negative probe, whose own serial the signer revoked in the
// same transaction), the policy and directory versions the signer issued
// it under, CapSeconds (min(604800, the machine max_ttl_seconds of the
// policy in force) at issuance, which is also the certificate's lifetime
// ValidBefore - (ValidAfter + 300), the signer's choice, Q-09-6), the
// request's full signing bytes (at most MaxRequest), the evidence
// presented (host-pop/v1 by the host key, then probe-pop/v1 by the probe
// key), the full certificate and its key ID. With them an auditor
// re-proves the issuance, and the revocation of a negative one, from the
// log alone.
type ProbeIssueBody struct {
	Serial           uint64
	Negative         bool
	PolicyVersion    uint64
	DirectoryVersion uint64
	CapSeconds       uint64
	Request          []byte
	Evidence         []wire.Evidence
	Cert             []byte
	KeyID            string
}

func (b *ProbeIssueBody) check() error {
	if len(b.Request) == 0 || len(b.Request) > MaxRequest || len(b.Evidence) > wire.MaxEvidence ||
		len(b.Cert) == 0 || len(b.Cert) > MaxCert || len(b.KeyID) == 0 || len(b.KeyID) > MaxKeyID {
		return fmt.Errorf("%w: probe_issue body size", ErrMalformedLeaf)
	}
	for _, e := range b.Evidence {
		if len(e.Type) == 0 || len(e.Type) > wire.MaxEvidenceType || len(e.Blob) > wire.MaxEvidenceBlob {
			return fmt.Errorf("%w: evidence size", ErrMalformedLeaf)
		}
	}
	return nil
}

// Encode encodes the body: the serial (uint64), Negative (one byte, 0 or
// 1), the policy and directory versions and CapSeconds (uint64 each), the
// request, the evidence and the certificate (uint24-length prefixed each)
// and the key ID (uint16).
func (b *ProbeIssueBody) Encode() ([]byte, error) {
	if err := b.check(); err != nil {
		return nil, err
	}
	var c cryptobyte.Builder
	c.AddUint64(b.Serial)
	var neg uint8
	if b.Negative {
		neg = 1
	}
	c.AddUint8(neg)
	c.AddUint64(b.PolicyVersion)
	c.AddUint64(b.DirectoryVersion)
	c.AddUint64(b.CapSeconds)
	c.AddUint24LengthPrefixed(func(c *cryptobyte.Builder) { c.AddBytes(b.Request) })
	c.AddUint24LengthPrefixed(func(c *cryptobyte.Builder) {
		for _, e := range b.Evidence {
			add16(c, []byte(e.Type))
			add16(c, e.Blob)
		}
	})
	c.AddUint24LengthPrefixed(func(c *cryptobyte.Builder) { c.AddBytes(b.Cert) })
	add16(&c, []byte(b.KeyID))
	return c.Bytes()
}

// DecodeProbeIssueBody decodes a probe_issue body strictly: a Negative
// byte other than 0 or 1 is refused. Every error wraps ErrMalformedLeaf.
func DecodeProbeIssueBody(data []byte) (*ProbeIssueBody, error) {
	s := cryptobyte.String(data)
	var (
		b        ProbeIssueBody
		neg      uint8
		request  cryptobyte.String
		evidence cryptobyte.String
		certB    cryptobyte.String
		keyID    []byte
	)
	if !s.ReadUint64(&b.Serial) || !s.ReadUint8(&neg) || !s.ReadUint64(&b.PolicyVersion) ||
		!s.ReadUint64(&b.DirectoryVersion) || !s.ReadUint64(&b.CapSeconds) || !s.ReadUint24LengthPrefixed(&request) ||
		!s.ReadUint24LengthPrefixed(&evidence) || !s.ReadUint24LengthPrefixed(&certB) || !read16(&s, &keyID, MaxKeyID) ||
		!s.Empty() {
		return nil, ErrMalformedLeaf
	}
	if neg > 1 {
		return nil, fmt.Errorf("%w: the negative flag is %d, not 0 or 1", ErrMalformedLeaf, neg)
	}
	b.Negative = neg == 1
	for !evidence.Empty() {
		if len(b.Evidence) == wire.MaxEvidence {
			return nil, fmt.Errorf("%w: too many evidence items", ErrMalformedLeaf)
		}
		var typ, blob []byte
		if !read16(&evidence, &typ, wire.MaxEvidenceType) || len(typ) == 0 ||
			!read16(&evidence, &blob, wire.MaxEvidenceBlob) {
			return nil, ErrMalformedLeaf
		}
		b.Evidence = append(b.Evidence, wire.Evidence{Type: string(typ), Blob: blob})
	}
	b.Request = append([]byte(nil), request...)
	b.Cert = append([]byte(nil), certB...)
	b.KeyID = string(keyID)
	if err := b.check(); err != nil {
		return nil, err
	}
	return &b, nil
}

// RevokedEntries returns the revocation a probe_issue leaf records (03-10):
// for a Negative body exactly one serial entry, the certificate's own
// serial under the CA key that signed it (its SignatureKey, SSH wire
// format) with the certificate's valid_before, and nothing for a positive
// body. It is the one derivation of that entry: the signer's revocation
// row, its logged revocation set (at issuance and at restart) and audit
// all take it from here, so rows and leaves cannot disagree. The
// certificate must parse and carry the body's serial.
func (b *ProbeIssueBody) RevokedEntries() ([]RevokedEntry, error) {
	if !b.Negative {
		return nil, nil
	}
	pub, err := ssh.ParsePublicKey(b.Cert)
	if err != nil {
		return nil, fmt.Errorf("%w: the probe certificate does not parse: %w", ErrMalformedLeaf, err)
	}
	c, ok := pub.(*ssh.Certificate)
	if !ok || c.SignatureKey == nil || c.Serial != b.Serial {
		return nil, fmt.Errorf("%w: the probe certificate is not a certificate of serial %d", ErrMalformedLeaf, b.Serial)
	}
	e := RevokedEntry{Kind: RevokedSerial, CAKey: c.SignatureKey.Marshal(), Serial: b.Serial, ValidBeforeSeconds: c.ValidBefore}
	if err := e.check(); err != nil {
		return nil, err
	}
	return []RevokedEntry{e}, nil
}

// Revoked entry kinds of a RevokedEntry: a certificate serial under a CA
// key, a key ID, or a public key. The 03-01 tracer writes serial entries
// only; the other two arrive with 03-03.
const (
	RevokedSerial uint8 = 1
	RevokedKeyID  uint8 = 2
	RevokedKey    uint8 = 3
)

// RevokedEntry is one entry a revocation resolved to: for RevokedSerial
// the CA key (SSH wire format) and the serial, for RevokedKeyID the CA key
// and the key ID (OpenSSH scopes a key ID revocation to a CA), for
// RevokedKey the public key (SSH wire format). ValidBeforeSeconds is the
// revoked certificate's valid_before, 0 when not known; an explicit key
// entry is no certificate and never expires, so it carries 0.
type RevokedEntry struct {
	Kind               uint8
	CAKey              []byte
	Serial             uint64
	KeyID              string
	Key                []byte
	ValidBeforeSeconds uint64
}

func (e *RevokedEntry) check() error {
	switch {
	case e.Kind < RevokedSerial || e.Kind > RevokedKey:
		return fmt.Errorf("%w: revoked entry kind", ErrMalformedLeaf)
	case len(e.CAKey) > wire.MaxSubjectKeyLen || len(e.Key) > wire.MaxSubjectKeyLen || len(e.KeyID) > MaxKeyID:
		return fmt.Errorf("%w: revoked entry size", ErrMalformedLeaf)
	}
	// Each kind carries exactly its own fields, so no reader can take an
	// entry of one kind for a revocation of another.
	switch e.Kind {
	case RevokedSerial:
		if len(e.CAKey) == 0 || e.Serial == 0 {
			return fmt.Errorf("%w: a serial entry needs a CA key and a serial above 0", ErrMalformedLeaf)
		}
		if e.KeyID != "" || len(e.Key) != 0 {
			return fmt.Errorf("%w: a serial entry carries no key ID and no key", ErrMalformedLeaf)
		}
	case RevokedKeyID:
		if len(e.CAKey) == 0 || e.KeyID == "" {
			return fmt.Errorf("%w: a key ID entry needs a CA key and a key ID", ErrMalformedLeaf)
		}
		if e.Serial != 0 || len(e.Key) != 0 {
			return fmt.Errorf("%w: a key ID entry carries no serial and no key", ErrMalformedLeaf)
		}
	case RevokedKey:
		if len(e.Key) == 0 {
			return fmt.Errorf("%w: a key entry needs a key", ErrMalformedLeaf)
		}
		if len(e.CAKey) != 0 || e.Serial != 0 || e.KeyID != "" || e.ValidBeforeSeconds != 0 {
			return fmt.Errorf("%w: a key entry carries no CA key, serial, key ID or valid_before", ErrMalformedLeaf)
		}
	}
	return nil
}

// RevokeBody records one accepted revocation (kind 9): the policy version
// its admin evidence was verified under, the time the signer resolved the
// request (ResolvedAtSeconds, whole seconds; times 10^6 never above the
// leaf's TimeMicros, which appendLocked may only raise), the request's
// full signing bytes (at most MaxRequest), the evidence presented and the
// entries the request resolved to (possibly none).
type RevokeBody struct {
	PolicyVersion     uint64
	ResolvedAtSeconds uint64
	Request           []byte
	Evidence          []wire.Evidence
	Entries           []RevokedEntry
}

func (b *RevokeBody) check() error {
	if len(b.Request) == 0 || len(b.Request) > MaxRequest || len(b.Evidence) > wire.MaxEvidence ||
		len(b.Entries) > MaxRevokedEntries {
		return fmt.Errorf("%w: revoke body size", ErrMalformedLeaf)
	}
	for _, e := range b.Evidence {
		if len(e.Type) == 0 || len(e.Type) > wire.MaxEvidenceType || len(e.Blob) > wire.MaxEvidenceBlob {
			return fmt.Errorf("%w: evidence size", ErrMalformedLeaf)
		}
	}
	for i := range b.Entries {
		if err := b.Entries[i].check(); err != nil {
			return err
		}
	}
	return nil
}

// Encode encodes the body.
func (b *RevokeBody) Encode() ([]byte, error) {
	if err := b.check(); err != nil {
		return nil, err
	}
	var c cryptobyte.Builder
	c.AddUint64(b.PolicyVersion)
	c.AddUint64(b.ResolvedAtSeconds)
	c.AddUint24LengthPrefixed(func(c *cryptobyte.Builder) { c.AddBytes(b.Request) })
	c.AddUint24LengthPrefixed(func(c *cryptobyte.Builder) {
		for _, e := range b.Evidence {
			add16(c, []byte(e.Type))
			add16(c, e.Blob)
		}
	})
	c.AddUint24LengthPrefixed(func(c *cryptobyte.Builder) { addEntries(c, b.Entries) })
	return c.Bytes()
}

// DecodeRevokeBody decodes a revoke body strictly. Every error wraps
// ErrMalformedLeaf.
func DecodeRevokeBody(data []byte) (*RevokeBody, error) {
	s := cryptobyte.String(data)
	var (
		b                          RevokeBody
		request, evidence, entries cryptobyte.String
	)
	if !s.ReadUint64(&b.PolicyVersion) || !s.ReadUint64(&b.ResolvedAtSeconds) ||
		!s.ReadUint24LengthPrefixed(&request) || !s.ReadUint24LengthPrefixed(&evidence) ||
		!s.ReadUint24LengthPrefixed(&entries) || !s.Empty() {
		return nil, ErrMalformedLeaf
	}
	var err error
	if b.Evidence, err = readEvidence(&evidence); err != nil {
		return nil, err
	}
	if b.Entries, err = readEntries(&entries, MaxRevokedEntries); err != nil {
		return nil, err
	}
	b.Request = append([]byte(nil), request...)
	if err = b.check(); err != nil {
		return nil, err
	}
	return &b, nil
}

// RecoveryBody records one revocation recovery (kind 15, 03-06b): the
// policy version its admin evidence was verified under, the time the
// signer resolved it (ResolvedAtSeconds, whole seconds; times 10^6 never
// above the leaf's TimeMicros), the recovery request's full signing bytes
// (wire.ParseRecoverySigningBytes reads them; at most
// wire.MaxRecoveryRequest), the evidence presented and the entries the
// recovery derived (krl.RecoveryEntries; at most MaxRecoveryEntries, each
// checked like a revoke entry's). The whole body is at most
// MaxRecoveryBody.
type RecoveryBody struct {
	PolicyVersion     uint64
	ResolvedAtSeconds uint64
	Request           []byte
	Evidence          []wire.Evidence
	Entries           []RevokedEntry
}

func (b *RecoveryBody) check() error {
	switch {
	case len(b.Request) == 0 || len(b.Request) > wire.MaxRecoveryRequest:
		return fmt.Errorf("%w: revocation_recovery request size", ErrMalformedLeaf)
	case len(b.Evidence) > wire.MaxEvidence:
		return fmt.Errorf("%w: revocation_recovery evidence count", ErrMalformedLeaf)
	case len(b.Entries) > MaxRecoveryEntries:
		return fmt.Errorf("%w: revocation_recovery lists more than %d entries", ErrMalformedLeaf, MaxRecoveryEntries)
	}
	for _, e := range b.Evidence {
		if len(e.Type) == 0 || len(e.Type) > wire.MaxEvidenceType || len(e.Blob) > wire.MaxEvidenceBlob {
			return fmt.Errorf("%w: evidence size", ErrMalformedLeaf)
		}
	}
	for i := range b.Entries {
		if err := b.Entries[i].check(); err != nil {
			return err
		}
	}
	return nil
}

// Encode encodes the body. It refuses a body above MaxRecoveryBody.
func (b *RecoveryBody) Encode() ([]byte, error) {
	if err := b.check(); err != nil {
		return nil, err
	}
	var c cryptobyte.Builder
	c.AddUint64(b.PolicyVersion)
	c.AddUint64(b.ResolvedAtSeconds)
	c.AddUint24LengthPrefixed(func(c *cryptobyte.Builder) { c.AddBytes(b.Request) })
	c.AddUint24LengthPrefixed(func(c *cryptobyte.Builder) {
		for _, e := range b.Evidence {
			add16(c, []byte(e.Type))
			add16(c, e.Blob)
		}
	})
	c.AddUint24LengthPrefixed(func(c *cryptobyte.Builder) { addEntries(c, b.Entries) })
	out, err := c.Bytes()
	if err != nil {
		return nil, fmt.Errorf("%w: revocation_recovery body: %w", ErrMalformedLeaf, err)
	}
	if len(out) > MaxRecoveryBody {
		return nil, fmt.Errorf("%w: revocation_recovery body of %d bytes, above %d", ErrMalformedLeaf, len(out), MaxRecoveryBody)
	}
	return out, nil
}

// DecodeRecoveryBody decodes a revocation_recovery body strictly. Every
// error wraps ErrMalformedLeaf.
func DecodeRecoveryBody(data []byte) (*RecoveryBody, error) {
	if len(data) > MaxRecoveryBody {
		return nil, fmt.Errorf("%w: revocation_recovery body of %d bytes, above %d", ErrMalformedLeaf, len(data), MaxRecoveryBody)
	}
	s := cryptobyte.String(data)
	var (
		b                          RecoveryBody
		request, evidence, entries cryptobyte.String
	)
	if !s.ReadUint64(&b.PolicyVersion) || !s.ReadUint64(&b.ResolvedAtSeconds) ||
		!s.ReadUint24LengthPrefixed(&request) || !s.ReadUint24LengthPrefixed(&evidence) ||
		!s.ReadUint24LengthPrefixed(&entries) || !s.Empty() {
		return nil, ErrMalformedLeaf
	}
	var err error
	if b.Evidence, err = readEvidence(&evidence); err != nil {
		return nil, err
	}
	if b.Entries, err = readEntries(&entries, MaxRecoveryEntries); err != nil {
		return nil, err
	}
	b.Request = append([]byte(nil), request...)
	if err = b.check(); err != nil {
		return nil, err
	}
	return &b, nil
}

// HostForgetBody records one forget the signer authorized (kind 16,
// 03-08c): the policy version its admin evidence was verified under, the
// version of the directory in force then, the time the signer decided it
// (ResolvedAtSeconds, whole seconds; times 10^6 never above the leaf's
// TimeMicros, which appendLocked may only raise), the forget request's
// full signing bytes (wire.ParseForgetSigningBytes reads them; at most
// MaxRequest) and the evidence presented.
type HostForgetBody struct {
	PolicyVersion     uint64
	DirectoryVersion  uint64
	ResolvedAtSeconds uint64
	Request           []byte
	Evidence          []wire.Evidence
}

func (b *HostForgetBody) check() error {
	if len(b.Request) == 0 || len(b.Request) > MaxRequest || len(b.Evidence) > wire.MaxEvidence {
		return fmt.Errorf("%w: host_forget body size", ErrMalformedLeaf)
	}
	for _, e := range b.Evidence {
		if len(e.Type) == 0 || len(e.Type) > wire.MaxEvidenceType || len(e.Blob) > wire.MaxEvidenceBlob {
			return fmt.Errorf("%w: evidence size", ErrMalformedLeaf)
		}
	}
	return nil
}

// Encode encodes the body.
func (b *HostForgetBody) Encode() ([]byte, error) {
	if err := b.check(); err != nil {
		return nil, err
	}
	var c cryptobyte.Builder
	c.AddUint64(b.PolicyVersion)
	c.AddUint64(b.DirectoryVersion)
	c.AddUint64(b.ResolvedAtSeconds)
	c.AddUint24LengthPrefixed(func(c *cryptobyte.Builder) { c.AddBytes(b.Request) })
	c.AddUint24LengthPrefixed(func(c *cryptobyte.Builder) {
		for _, e := range b.Evidence {
			add16(c, []byte(e.Type))
			add16(c, e.Blob)
		}
	})
	return c.Bytes()
}

// DecodeHostForgetBody decodes a host_forget body strictly. Every error
// wraps ErrMalformedLeaf.
func DecodeHostForgetBody(data []byte) (*HostForgetBody, error) {
	s := cryptobyte.String(data)
	var (
		b                 HostForgetBody
		request, evidence cryptobyte.String
	)
	if !s.ReadUint64(&b.PolicyVersion) || !s.ReadUint64(&b.DirectoryVersion) || !s.ReadUint64(&b.ResolvedAtSeconds) ||
		!s.ReadUint24LengthPrefixed(&request) || !s.ReadUint24LengthPrefixed(&evidence) || !s.Empty() {
		return nil, ErrMalformedLeaf
	}
	var err error
	if b.Evidence, err = readEvidence(&evidence); err != nil {
		return nil, err
	}
	b.Request = append([]byte(nil), request...)
	if err = b.check(); err != nil {
		return nil, err
	}
	return &b, nil
}

// addEntries appends the revoked entries in the layout of a revoke body.
func addEntries(c *cryptobyte.Builder, entries []RevokedEntry) {
	for _, e := range entries {
		c.AddUint8(e.Kind)
		add16(c, e.CAKey)
		c.AddUint64(e.Serial)
		add16(c, []byte(e.KeyID))
		add16(c, e.Key)
		c.AddUint64(e.ValidBeforeSeconds)
	}
}

// readEvidence reads the evidence items of a revoke, recovery or
// host_forget body.
func readEvidence(evidence *cryptobyte.String) ([]wire.Evidence, error) {
	var out []wire.Evidence
	for !evidence.Empty() {
		if len(out) == wire.MaxEvidence {
			return nil, fmt.Errorf("%w: too many evidence items", ErrMalformedLeaf)
		}
		var typ, blob []byte
		if !read16(evidence, &typ, wire.MaxEvidenceType) || len(typ) == 0 ||
			!read16(evidence, &blob, wire.MaxEvidenceBlob) {
			return nil, ErrMalformedLeaf
		}
		out = append(out, wire.Evidence{Type: string(typ), Blob: blob})
	}
	return out, nil
}

// readEntries reads at most limit revoked entries in the layout of a
// revoke body. Empty fields decode as nil, so decode-then-encode is exact
// and a decoded body compares equal to the one that was encoded.
func readEntries(entries *cryptobyte.String, limit int) ([]RevokedEntry, error) {
	var out []RevokedEntry
	for !entries.Empty() {
		if len(out) == limit {
			return nil, fmt.Errorf("%w: too many revoked entries", ErrMalformedLeaf)
		}
		var (
			e                 RevokedEntry
			caKey, keyID, key []byte
		)
		if !entries.ReadUint8(&e.Kind) || !read16(entries, &caKey, wire.MaxSubjectKeyLen) ||
			!entries.ReadUint64(&e.Serial) || !read16(entries, &keyID, MaxKeyID) ||
			!read16(entries, &key, wire.MaxSubjectKeyLen) || !entries.ReadUint64(&e.ValidBeforeSeconds) {
			return nil, ErrMalformedLeaf
		}
		if len(caKey) > 0 {
			e.CAKey = caKey
		}
		if len(key) > 0 {
			e.Key = key
		}
		e.KeyID = string(keyID)
		out = append(out, e)
	}
	return out, nil
}

// KRLPublishBody records one published KRL version (kind 10): its version,
// the trust bundle version in force, the manifest's issued_at in whole
// seconds, the SHA-256 of the KRL bytes, and the canonical manifest with
// its detached SSHSIG by the ops key (namespace keyroster/krl/v1). The KRL
// bytes themselves are not in the leaf; the manifest binds them.
type KRLPublishBody struct {
	KRLVersion      uint64
	BundleVersion   uint64
	IssuedAtSeconds uint64
	SHA256          [32]byte
	Manifest        []byte
	Sig             []byte
}

func (b *KRLPublishBody) check() error {
	if b.KRLVersion == 0 || len(b.Manifest) == 0 || len(b.Manifest) > MaxManifest ||
		len(b.Sig) == 0 || len(b.Sig) > MaxManifestSig {
		return fmt.Errorf("%w: krl_publish body", ErrMalformedLeaf)
	}
	return nil
}

// Encode encodes the body.
func (b *KRLPublishBody) Encode() ([]byte, error) {
	if err := b.check(); err != nil {
		return nil, err
	}
	var c cryptobyte.Builder
	c.AddUint64(b.KRLVersion)
	c.AddUint64(b.BundleVersion)
	c.AddUint64(b.IssuedAtSeconds)
	c.AddBytes(b.SHA256[:])
	add16(&c, b.Manifest)
	add16(&c, b.Sig)
	return c.Bytes()
}

// DecodeKRLPublishBody decodes a krl_publish body strictly. Every error
// wraps ErrMalformedLeaf.
func DecodeKRLPublishBody(data []byte) (*KRLPublishBody, error) {
	s := cryptobyte.String(data)
	var (
		b      KRLPublishBody
		digest []byte
	)
	if !s.ReadUint64(&b.KRLVersion) || !s.ReadUint64(&b.BundleVersion) || !s.ReadUint64(&b.IssuedAtSeconds) ||
		!s.ReadBytes(&digest, 32) || !read16(&s, &b.Manifest, MaxManifest) || !read16(&s, &b.Sig, MaxManifestSig) ||
		!s.Empty() {
		return nil, ErrMalformedLeaf
	}
	copy(b.SHA256[:], digest)
	if err := b.check(); err != nil {
		return nil, err
	}
	return &b, nil
}

func add16(b *cryptobyte.Builder, v []byte) {
	b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(v) })
}

// read16 reads a uint16-length-prefixed field of at most limit bytes and
// copies it out of the input.
func read16(s *cryptobyte.String, out *[]byte, limit int) bool {
	var v cryptobyte.String
	if !s.ReadUint16LengthPrefixed(&v) || len(v) > limit {
		return false
	}
	*out = append([]byte(nil), v...)
	return true
}
