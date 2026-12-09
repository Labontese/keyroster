package cert

import (
	"bytes"
	"slices"

	"golang.org/x/crypto/ssh"
)

// MaxHostLifetime is the longest host certificate lifetime, 30 days
// (D-16): the signer chooses min(MaxHostLifetime, the host cap in force)
// (03-09, Q-09-6).
const MaxHostLifetime = 2592000

// HostPrev is the latest host certificate for one host key (03-09), as the
// signer's host index and audit verify keep it: the certificate, the host
// cap recorded at its issuance (the host_issue leaf's CapSeconds), the
// directory version it was issued under, whether it was revoked, at which
// directory version, and whether a revocation_recovery carried it (Carried)
// rather than a host_issue leaf issuing it (03-13). CAKeyTrusted is not
// index state: the caller sets it, at the request's time, to whether the
// trust bundle in force trusts the certificate's signing key for the host
// role (trust.CAKeyTrustedAt: active, next, or draining before its end),
// the keys a host agent accepts a host certificate from (03-13).
type HostPrev struct {
	Cert           *ssh.Certificate
	CapSeconds     uint64
	IssuedUnderDir uint64
	Revoked        bool
	RevokedAtDir   uint64
	Carried        bool
	CAKeyTrusted   bool
}

// HostCertRecent is the one host_cert_recent rule (03-09, Q-09-2, Q-09-5,
// Q-09-6), shared by the signer and audit verify. For a new request for the
// host key whose latest certificate is prev, at now, under the host cap in
// force capInForce (the policy in force's host max_ttl_seconds: directory
// host entries carry no TTL; a later plan that adds a host TTL elsewhere
// passes the smaller value), the directory version in force curDir and the
// entry's principals, it returns:
//   - "cert_revoked" while prev is revoked and no newer directory version
//     than the one in force when it was revoked is installed (Q-09-5); ""
//     once one is;
//   - "" when prev and signedBy are both given, prev was signed by another
//     key than signedBy, the key that signs the new certificate, and prev
//     is not both Carried and CAKeyTrusted: a change of the host CA key
//     lifts the bound once per host key per change (03-13). A nil on either
//     side keeps the rule below, and so does a carried prev whose signing
//     key the bundle in force still trusts, because a certificate a
//     recovery carried may be signed by any CA key of its role in the
//     bundle and its key says nothing about a change of the key that signs.
//     A carried prev whose key is retired, absent or past its draining end
//     lifts the bound as an issued one does, since a host agent refuses it;
//     so a certificate forged with a retired CA key and carried in still
//     yields one extra certificate per host key;
//   - "" when the principals differ (as sorted lists) and prev was issued
//     under an older directory version: an admin-signed principal change
//     lifts the bound once per host key per directory version (Q-09-2);
//   - "host_cert_recent" while now is before prev's issuance (ValidAfter +
//     300) plus a third of min(prev.CapSeconds, min(2592000, capInForce)):
//     the window comes from the policy caps, never from prev's own
//     lifetime or a requested valid_for, and raising the cap never
//     lengthens a window already running;
//   - "" otherwise, and for no prev.
//
// The signer passes uint64(now.Unix()), the instant it gives cert.Build;
// audit passes the new certificate's ValidAfter + 300. The signer passes its
// host CA key in force as signedBy; audit passes the new certificate's
// SignatureKey. Each sets prev.CAKeyTrusted at that now from its bundle in
// force: the signer's installed bundle, audit's bundle at the entry, which
// is the same bundle (03-13).
func HostCertRecent(prev HostPrev, now, capInForce, curDir uint64, principals []string, signedBy ssh.PublicKey) string {
	if prev.Cert == nil {
		return ""
	}
	if prev.Revoked {
		if curDir <= prev.RevokedAtDir {
			return "cert_revoked"
		}
		return ""
	}
	// A change of the key that signs host certificates (an emergency
	// replacement or a switch of the host CA, 03-13) lifts the window once:
	// the new certificate becomes prev, so a second request inside its
	// window is re-delivered. A carried prev keeps the window only while
	// the bundle in force trusts its signing key (03-13).
	if (!prev.Carried || !prev.CAKeyTrusted) && prev.Cert.SignatureKey != nil && signedBy != nil && !bytes.Equal(prev.Cert.SignatureKey.Marshal(), signedBy.Marshal()) {
		return ""
	}
	if !sameSorted(prev.Cert.ValidPrincipals, principals) && prev.IssuedUnderDir < curDir {
		return ""
	}
	window := min(prev.CapSeconds, min(MaxHostLifetime, capInForce)) / 3
	if now < prev.Cert.ValidAfter+uint64(backdate.Seconds())+window {
		return "host_cert_recent"
	}
	return ""
}

func sameSorted(a, b []string) bool {
	x, y := slices.Clone(a), slices.Clone(b)
	slices.Sort(x)
	slices.Sort(y)
	return slices.Equal(x, y)
}
