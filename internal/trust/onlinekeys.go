package trust

import (
	"fmt"

	"golang.org/x/crypto/ssh"
)

// checkOnlineKeyTransitions is the chain rule for the ops and log entries of
// a successor (03-13b), run by checkCATransitions after the CA roles so that
// it shares their key sets: prevKeys holds every key of prev (its CA entries
// in any state, its ops key, its log key and its root keys) and added the
// keys the successor adds for a CA. Each entry, the ops entry first, must be
// byte-identical to prev's, or carry a key that is in neither set; such a
// new key goes into added, so the two entries never change to one key.
// Anything else is ErrVersionChain naming the entry. A key equal to prev's
// own key of the entry with another field changed (a new custody) is
// refused too: a key moved into new custody is a new key, as for a root
// (checkCarriedCustody). Whether a new key is a newer stored generation is
// the signer's and audit's rule, not this one's, since bundle entries carry
// no generation.
func checkOnlineKeyTransitions(prev, next *Bundle, prevKeys, added map[string]bool) error {
	logOf := func(e LogEntry) KeyEntry { return KeyEntry{Key: e.Key, Alg: e.Alg, Custody: e.Custody} }
	for _, c := range []struct {
		entry        string
		old, cur     KeyEntry
		sameAsBefore bool
	}{
		{"ops key", prev.OpsKey, next.OpsKey, next.OpsKey == prev.OpsKey},
		{"log key", logOf(prev.Log), logOf(next.Log), next.Log == prev.Log},
	} {
		if c.sameAsBefore {
			continue
		}
		pub, err := ParseKey(c.cur.Key)
		if err != nil {
			return fmt.Errorf("%w: %s: %w", ErrInvalid, c.entry, err)
		}
		k := string(pub.Marshal())
		refuse := func(reason string) error {
			return fmt.Errorf("%w: %s: %s (%s)", ErrVersionChain, c.entry, reason, ssh.FingerprintSHA256(pub))
		}
		switch {
		case c.cur.Key == c.old.Key:
			return refuse("the entry changes but keeps the previous bundle's key (a key in new custody is a new key)")
		case prevKeys[k]:
			return refuse("the new key equals a key of the previous bundle")
		case added[k]:
			return refuse("the new key is also added elsewhere in this successor")
		}
		added[k] = true
	}
	return nil
}

// rotatedLogEntry is the log entry of a successor whose new log key is
// rotate (03-13b): rotate's key, algorithm and custody, and the origin
// LogOrigin derives from the key. The log key in force is refused, since
// the chain rule would take it for an unchanged entry; every other check
// of the new key is Validate's and the chain rule's.
func rotatedLogEntry(prev *Bundle, rotate KeyEntry) (LogEntry, error) {
	pub, err := ParseKey(rotate.Key)
	if err != nil {
		return LogEntry{}, fmt.Errorf("%w: the new log key: %w", ErrInvalid, err)
	}
	if rotate.Key == prev.Log.Key {
		return LogEntry{}, fmt.Errorf("%w: log key: the new log key is the log key in force (%s)", ErrVersionChain, ssh.FingerprintSHA256(pub))
	}
	return LogEntry{Key: rotate.Key, Alg: rotate.Alg, Custody: rotate.Custody, Origin: LogOrigin(pub)}, nil
}
