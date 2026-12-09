package cert

import (
	"testing"

	"golang.org/x/crypto/ssh"
)

// hostPrev is a previous host certificate issued at issued (ValidAfter +
// 300) for life seconds, for principals.
func hostPrev(issued, life, capSeconds, dir uint64, principals ...string) HostPrev {
	return HostPrev{
		Cert:           &ssh.Certificate{ValidAfter: issued - 300, ValidBefore: issued + life, ValidPrincipals: principals},
		CapSeconds:     capSeconds,
		IssuedUnderDir: dir,
	}
}

// TestHostCertRecent is the one host_cert_recent rule (03-09, Q-09-2,
// Q-09-5, Q-09-6).
func TestHostCertRecent(t *testing.T) {
	const t0 = 1_800_000_000
	web := []string{"web1"}
	t.Run("boundary", func(t *testing.T) {
		for _, c := range []uint64{90, 2592000} {
			p := hostPrev(t0, c, c, 1, web...)
			if got := HostCertRecent(p, t0+c/3-1, c, 1, web, nil); got != "host_cert_recent" {
				t.Errorf("cap %d at -1: %q, want host_cert_recent", c, got)
			}
			if got := HostCertRecent(p, t0+c/3, c, 1, web, nil); got != "" {
				t.Errorf("cap %d at 0: %q, want not recent", c, got)
			}
		}
	})
	t.Run("prev_lifetime_does_not_shorten", func(t *testing.T) {
		for _, life := range []uint64{1, 2, 3} {
			p := hostPrev(t0, life, 2592000, 1, web...)
			if got := HostCertRecent(p, t0+29, 90, 1, web, nil); got != "host_cert_recent" {
				t.Errorf("a %d s previous lifetime at +29 s: %q, want the 30 s window of the 90 s cap", life, got)
			}
			if got := HostCertRecent(p, t0+30, 90, 1, web, nil); got != "" {
				t.Errorf("a %d s previous lifetime at +30 s: %q, want not recent", life, got)
			}
		}
	})
	t.Run("lowered_cap_shortens_window", func(t *testing.T) {
		p := hostPrev(t0, 2592000, 2592000, 1, web...)
		if got := HostCertRecent(p, t0+30, 90, 1, web, nil); got != "" {
			t.Fatalf("a cap lowered to 90 s at +30 s: %q, want not recent", got)
		}
	})
	t.Run("raised_cap_does_not_extend_window", func(t *testing.T) {
		p := hostPrev(t0, 86400, 86400, 1, web...)
		if got := HostCertRecent(p, t0+8*3600-1, 2592000, 1, web, nil); got != "host_cert_recent" {
			t.Fatalf("at 8 h - 1 s: %q, want recent", got)
		}
		if got := HostCertRecent(p, t0+8*3600, 2592000, 1, web, nil); got != "" {
			t.Fatalf("a cap raised from 1 day to 30 days at 8 h: %q, want the 8-hour window kept", got)
		}
	})
	t.Run("stale_agent_cap_not_stranded", func(t *testing.T) {
		p := hostPrev(t0, 2592000, 2592000, 1, web...)
		if got := HostCertRecent(p, t0+20*86400, 86400, 1, web, nil); got != "" {
			t.Fatalf("a 30-day certificate at 20 days under a 1-day cap: %q, want not recent", got)
		}
	})
	t.Run("principals_order_is_no_change", func(t *testing.T) {
		p := hostPrev(t0, 90, 90, 1, "web1", "web1.lab")
		if got := HostCertRecent(p, t0+1, 90, 2, []string{"web1.lab", "web1"}, nil); got != "host_cert_recent" {
			t.Fatalf("principals in another order: %q, want recent", got)
		}
	})
	t.Run("principals_change_bypasses_once_per_version", func(t *testing.T) {
		p := hostPrev(t0, 90, 90, 1, web...)
		if got := HostCertRecent(p, t0+1, 90, 2, []string{"web1", "www"}, nil); got != "" {
			t.Fatalf("a principal change under a newer version: %q, want not recent", got)
		}
		p.IssuedUnderDir = 2
		if got := HostCertRecent(p, t0+1, 90, 2, []string{"web1", "www"}, nil); got != "host_cert_recent" {
			t.Fatalf("the exception within the same directory version: %q, want recent", got)
		}
	})
	t.Run("cert_revoked_until_new_directory", func(t *testing.T) {
		p := hostPrev(t0, 90, 90, 1, web...)
		p.Revoked, p.RevokedAtDir = true, 3
		if got := HostCertRecent(p, t0+1000, 90, 3, web, nil); got != "cert_revoked" {
			t.Fatalf("revoked at v3, v3 in force: %q, want cert_revoked", got)
		}
		if got := HostCertRecent(p, t0+1, 90, 4, web, nil); got != "" {
			t.Fatalf("revoked at v3, v4 in force: %q, want released", got)
		}
	})
	t.Run("no_prev", func(t *testing.T) {
		if got := HostCertRecent(HostPrev{}, t0, 90, 1, web, nil); got != "" {
			t.Fatalf("no previous certificate: %q", got)
		}
	})
	// The signing key (03-13): prev signed by A, the new certificate by
	// signedBy.
	a, b := newEd25519Signer(t).PublicKey(), newEd25519Signer(t).PublicKey()
	t.Run("signing_key_change_lifts_window", func(t *testing.T) {
		p := hostPrev(t0, 90, 90, 1, web...)
		p.Cert.SignatureKey = a
		if got := HostCertRecent(p, t0+10, 90, 1, web, b); got != "" {
			t.Fatalf("prev signed by A, signedBy B, inside the window: %q, want \"\" (the key change lifts the window)", got)
		}
	})
	t.Run("same_signing_key_keeps_window", func(t *testing.T) {
		p := hostPrev(t0, 90, 90, 1, web...)
		p.Cert.SignatureKey = a
		if got := HostCertRecent(p, t0+10, 90, 1, web, a); got != "host_cert_recent" {
			t.Fatalf("prev signed by A, signedBy A, inside the window: %q, want host_cert_recent", got)
		}
	})
	t.Run("one_nil_key_keeps_window", func(t *testing.T) {
		p := hostPrev(t0, 90, 90, 1, web...)
		p.Cert.SignatureKey = a
		if got := HostCertRecent(p, t0+10, 90, 1, web, nil); got != "host_cert_recent" {
			t.Fatalf("prev signed by A, signedBy nil, inside the window: %q, want host_cert_recent", got)
		}
		p.Cert.SignatureKey = nil
		if got := HostCertRecent(p, t0+10, 90, 1, web, b); got != "host_cert_recent" {
			t.Fatalf("prev with no signing key, signedBy B, inside the window: %q, want host_cert_recent", got)
		}
	})
	t.Run("carried_prev_keeps_window", func(t *testing.T) {
		p := hostPrev(t0, 90, 90, 1, web...)
		p.Cert.SignatureKey, p.Carried, p.CAKeyTrusted = a, true, true
		if got := HostCertRecent(p, t0+10, 90, 1, web, b); got != "host_cert_recent" {
			t.Fatalf("prev carried by a recovery, signed by A, A still trusted, signedBy B, inside the window: %q, want host_cert_recent (a carried certificate of a trusted key keeps the window)", got)
		}
		if got := HostCertRecent(p, t0+30, 90, 1, web, b); got != "" {
			t.Fatalf("prev carried by a recovery, signed by A, A still trusted, signedBy B, at +30 s: %q, want not recent (the window ends as before)", got)
		}
	})
	t.Run("carried_untrusted_key_lifts_window", func(t *testing.T) {
		p := hostPrev(t0, 90, 90, 1, web...)
		p.Cert.SignatureKey, p.Carried = a, true
		if got := HostCertRecent(p, t0+10, 90, 1, web, b); got != "" {
			t.Fatalf("prev carried by a recovery, signed by A, A no longer trusted, signedBy B, inside the window: %q, want \"\" (a host agent refuses that certificate, so the key change lifts the window)", got)
		}
	})
	t.Run("issued_trusted_key_lifts_window", func(t *testing.T) {
		p := hostPrev(t0, 90, 90, 1, web...)
		p.Cert.SignatureKey, p.CAKeyTrusted = a, true
		if got := HostCertRecent(p, t0+10, 90, 1, web, b); got != "" {
			t.Fatalf("prev issued by the signer, signed by A, A still trusted, signedBy B, inside the window: %q, want \"\" (an issued certificate's key change lifts the window)", got)
		}
	})
	t.Run("revoked_wins_over_key_change", func(t *testing.T) {
		p := hostPrev(t0, 90, 90, 1, web...)
		p.Cert.SignatureKey = a
		p.Revoked, p.RevokedAtDir = true, 3
		if got := HostCertRecent(p, t0+10, 90, 3, web, b); got != "cert_revoked" {
			t.Fatalf("revoked at v3, v3 in force, signedBy B: %q, want cert_revoked", got)
		}
	})
}
