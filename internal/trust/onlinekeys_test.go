package trust

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// Seeds of the online keys the ops and log cases use (03-13b): P-256, as the
// golden ops and log keys are.
const (
	// seedLogNext and seedOpsNext are the new keys a successor rotates to.
	seedLogNext = 70
	seedOpsNext = 71
	// seedLogEarlier and seedOpsEarlier are the keys of a previous bundle
	// whose log or ops key an earlier successor already replaced.
	seedLogEarlier = 72
	seedOpsEarlier = 73
)

// logEntryAt is a log entry with the key of seed in custody, its origin
// derived from the key (03-13b).
func logEntryAt(t *testing.T, seed byte, custody string) LogEntry {
	t.Helper()
	key := keyOf(p256Key(t, seed))
	return LogEntry{Key: key, Alg: ssh.KeyAlgoECDSA256, Custody: custody, Origin: originOf(t, key)}
}

// opsEntryAt is an ops entry with the key of seed in custody (03-13b).
func opsEntryAt(t *testing.T, seed byte, custody string) KeyEntry {
	t.Helper()
	return KeyEntry{Key: keyOf(p256Key(t, seed)), Alg: ssh.KeyAlgoECDSA256, Custody: custody}
}

// mustOnlineRefusal requires err to be ErrVersionChain naming the entry
// ("ops key" or "log key") and the reason (03-13b).
func mustOnlineRefusal(t *testing.T, err error, entry, reason string) {
	t.Helper()
	if !errors.Is(err, ErrVersionChain) {
		t.Fatalf("err = %v, want ErrVersionChain", err)
	}
	if want := entry + ": " + reason; !strings.Contains(err.Error(), want) {
		t.Fatalf("err = %q, want it to hold %q", err, want)
	}
}

// TestOnlineKeyTransitions (03-13b): the chain rule accepts an ops or log
// entry of a successor that is byte-identical to the previous bundle's, or
// whose key equals no key of the previous bundle (CA entries in any state,
// the ops key, the log key, the roots) and no key the successor adds
// elsewhere, and refuses everything else with ErrVersionChain naming the
// entry. Like TestCATransitions it calls checkCATransitions on a successor
// that has not been through Validate, so each refusal is the rule's own.
func TestOnlineKeyTransitions(t *testing.T) {
	const (
		ops = "ops key"
		log = "log key"
		// The reasons of the rule's refusals.
		reasonSameKey = "the entry changes but keeps the previous bundle's key (a key in new custody is a new key)"
		reasonPrevKey = "the new key equals a key of the previous bundle"
		reasonAdded   = "the new key is also added elsewhere in this successor"
	)
	u1 := goldenCA(t, RoleUser)
	n2 := caAt(t, RoleUser, seedCANext, "next", 2)
	// floorEnd is the switch floor of the user role in a successor issued at
	// the golden issued_at under the golden policy (03-12e).
	floorEnd := func() string {
		ttl, ok := RoleMaxTTL(goldenPolicy(t), RoleUser)
		if !ok {
			t.Fatal("the golden policy has no user profile")
		}
		floor, err := DrainFloor(goldenIssue, ttl, ttl)
		if err != nil {
			t.Fatal(err)
		}
		return unixFormat(floor)
	}()
	rotateLog := func(_, next *Bundle) { next.Log = logEntryAt(t, seedLogNext, "vtpm") }
	for _, c := range []struct {
		name       string
		prev, next []CAEntry // the user entries; nil is u1 alone
		edit       func(prev, next *Bundle)
		entry      string
		reason     string // "" accepts
	}{
		{name: "log_unchanged_ok",
			// A previous bundle whose log key an earlier successor replaced:
			// carried unchanged, it is accepted like the ca-init key.
			edit: func(prev, next *Bundle) {
				prev.Log = logEntryAt(t, seedLogEarlier, "software")
				next.Log = prev.Log
			}},
		{name: "ops_unchanged_ok",
			edit: func(prev, next *Bundle) {
				prev.OpsKey = opsEntryAt(t, seedOpsEarlier, "software")
				next.OpsKey = prev.OpsKey
			}},
		{name: "log_rotate_ok", edit: rotateLog},
		{name: "ops_rotate_ok",
			edit: func(_, next *Bundle) { next.OpsKey = opsEntryAt(t, seedOpsNext, "vtpm") }},
		{name: "ops_and_log_rotate_ok",
			edit: func(_, next *Bundle) {
				next.OpsKey = opsEntryAt(t, seedOpsNext, "vtpm")
				next.Log = logEntryAt(t, seedLogNext, "software")
			}},
		{name: "log_rotate_beside_ca_emergency_ok",
			next: []CAEntry{caAt(t, RoleUser, seedUserCA, "retired", 1), caAt(t, RoleUser, seedCAEmergency, "active", 2)},
			edit: rotateLog},
		{name: "log_rotate_beside_ca_next_ok",
			next: []CAEntry{u1, n2},
			edit: rotateLog},
		{name: "log_rotate_beside_ca_abort_ok",
			prev: []CAEntry{u1, n2},
			next: []CAEntry{u1, caAt(t, RoleUser, seedCANext, "retired", 2)},
			edit: rotateLog},
		{name: "log_rotate_beside_ca_switch_ok",
			prev: []CAEntry{u1, n2},
			next: []CAEntry{drainingAt(t, RoleUser, seedUserCA, 1, floorEnd), caAt(t, RoleUser, seedCANext, "active", 2)},
			edit: rotateLog},
		{name: "log_key_equals_prev_ca_key_refused",
			edit:  func(_, next *Bundle) { next.Log = logEntryAt(t, seedHostCA, "vtpm") },
			entry: log, reason: reasonPrevKey},
		{name: "log_key_equals_prev_retired_ca_key_refused",
			prev:  []CAEntry{u1, caAt(t, RoleUser, seedCANext, "retired", 2)},
			next:  []CAEntry{u1, caAt(t, RoleUser, seedCANext, "retired", 2)},
			edit:  func(_, next *Bundle) { next.Log = logEntryAt(t, seedCANext, "vtpm") },
			entry: log, reason: reasonPrevKey},
		{name: "log_key_equals_prev_ops_key_refused",
			edit:  func(_, next *Bundle) { next.Log = logEntryAt(t, seedOps, "vtpm") },
			entry: log, reason: reasonPrevKey},
		{name: "log_key_equals_prev_root_refused",
			// The successor's root set no longer lists root B.
			edit: func(_, next *Bundle) {
				next.Root.Keys = next.Root.Keys[:1]
				next.Log = logEntryAt(t, seedRootB, "vtpm")
			},
			entry: log, reason: reasonPrevKey},
		{name: "ops_key_equals_prev_ca_key_refused",
			edit:  func(_, next *Bundle) { next.OpsKey = opsEntryAt(t, seedUserCA, "vtpm") },
			entry: ops, reason: reasonPrevKey},
		{name: "ops_key_equals_prev_log_key_refused",
			edit:  func(_, next *Bundle) { next.OpsKey = opsEntryAt(t, seedLog, "vtpm") },
			entry: ops, reason: reasonPrevKey},
		{name: "log_same_key_changed_custody_refused",
			edit:  func(_, next *Bundle) { next.Log.Custody = "software" },
			entry: log, reason: reasonSameKey},
		{name: "ops_same_key_changed_custody_refused",
			edit:  func(_, next *Bundle) { next.OpsKey.Custody = "tpm" },
			entry: ops, reason: reasonSameKey},
		{name: "ops_log_swap_refused",
			// The ops entry is checked first, so it is the one named.
			edit: func(prev, next *Bundle) {
				next.OpsKey = KeyEntry{Key: prev.Log.Key, Alg: prev.Log.Alg, Custody: prev.Log.Custody}
				next.Log = LogEntry{Key: prev.OpsKey.Key, Alg: prev.OpsKey.Alg, Custody: prev.OpsKey.Custody, Origin: originOf(t, prev.OpsKey.Key)}
			},
			entry: ops, reason: reasonPrevKey},
		{name: "ops_and_log_rotate_to_one_new_key_refused",
			edit: func(_, next *Bundle) {
				next.OpsKey = opsEntryAt(t, seedLogNext, "vtpm")
				next.Log = logEntryAt(t, seedLogNext, "vtpm")
			},
			entry: log, reason: reasonAdded},
		{name: "log_key_equals_ca_key_added_in_same_successor_refused",
			next:  []CAEntry{u1, n2},
			edit:  func(_, next *Bundle) { next.Log = logEntryAt(t, seedCANext, "vtpm") },
			entry: log, reason: reasonAdded},
		{name: "ops_key_equals_ca_key_added_in_emergency_refused",
			next:  []CAEntry{caAt(t, RoleUser, seedUserCA, "retired", 1), caAt(t, RoleUser, seedCAEmergency, "active", 2)},
			edit:  func(_, next *Bundle) { next.OpsKey = opsEntryAt(t, seedCAEmergency, "vtpm") },
			entry: ops, reason: reasonAdded},
	} {
		t.Run(c.name, func(t *testing.T) {
			prevUser, nextUser := c.prev, c.next
			if prevUser == nil {
				prevUser = []CAEntry{u1}
			}
			if nextUser == nil {
				nextUser = slices.Clone(prevUser)
			}
			prev, next := caPair(t, prevUser, nextUser, c.edit)
			if next.Version == prev.Version {
				// Version 2, so that a draining entry validates (03-12e).
				next.Version = prev.Version + 1
			}
			if err := prev.Validate(); err != nil {
				t.Fatalf("the previous bundle does not validate: %v", err)
			}
			err := checkCATransitions(prev, next, goldenPolicy(t), goldenPolicy(t))
			if c.reason == "" {
				if err != nil {
					t.Fatalf("checkCATransitions: %v, want nil", err)
				}
				if verr := next.Validate(); verr != nil {
					t.Fatalf("an accepted successor does not validate: %v", verr)
				}
				return
			}
			mustOnlineRefusal(t, err, c.entry, c.reason)
		})
	}
	t.Run("validate_wins_over_the_rule", func(t *testing.T) {
		// On every production path Validate runs before the chain rule
		// (ParseBundle in VerifySuccessor, the builder's own Validate), so a
		// new log key equal to a key the same successor adds for a CA is
		// refused there as a duplicate key, before the rule's own reason.
		_, next := caPair(t, []CAEntry{u1}, []CAEntry{u1, n2}, func(_, next *Bundle) {
			next.Version = 2
			next.Log = logEntryAt(t, seedCANext, "vtpm")
		})
		if err := next.Validate(); !errors.Is(err, ErrDuplicateKey) {
			t.Fatalf("Validate = %v, want ErrDuplicateKey", err)
		}
	})
}
