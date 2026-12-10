package trust

import (
	"bytes"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// ActiveCA returns b's active CA entry for role, or the zero entry when b
// has none (03-12b).
func ActiveCA(b *Bundle, role string) CAEntry {
	for _, ca := range b.CAs {
		if ca.Role == role && ca.State == "active" {
			return ca
		}
	}
	return CAEntry{}
}

// IssuingCAs returns b's active and next CA entries for role, in
// generation order: the keys that may sign for the role. A retired entry
// is never among them, so an aborted next key answers for nobody
// (03-12b).
func IssuingCAs(b *Bundle, role string) []CAEntry {
	var out []CAEntry
	for _, ca := range b.CAs {
		if ca.Role == role && (ca.State == "active" || ca.State == "next") {
			out = append(out, ca)
		}
	}
	slices.SortStableFunc(out, func(x, y CAEntry) int {
		switch {
		case x.Generation < y.Generation:
			return -1
		case x.Generation > y.Generation:
			return 1
		}
		return 0
	})
	return out
}

// TrustedAt reports whether the entry's key is trusted at t, the one rule
// every reader of a time-aware CA set applies (03-12c): an active or next
// entry always; a draining one while t is strictly before its
// trusted_until, and never when that end does not parse; a retired one
// never.
func (e CAEntry) TrustedAt(t time.Time) bool {
	switch e.State {
	case "active", "next":
		return true
	case "draining":
		if checkTimestamp(e.TrustedUntil) != nil {
			return false
		}
		end, err := time.Parse(TimeFormat, e.TrustedUntil)
		return err == nil && t.Before(end)
	}
	return false
}

// TrustedCAs returns b's entries of role for which TrustedAt(t) holds, in
// generation order (03-12c). IssuingCAs stays the set that may sign.
func TrustedCAs(b *Bundle, role string, t time.Time) []CAEntry {
	var out []CAEntry
	for _, ca := range b.CAs {
		if ca.Role == role && ca.TrustedAt(t) {
			out = append(out, ca)
		}
	}
	slices.SortStableFunc(out, func(x, y CAEntry) int {
		switch {
		case x.Generation < y.Generation:
			return -1
		case x.Generation > y.Generation:
			return 1
		}
		return 0
	})
	return out
}

// CAKeyTrustedAt reports whether key is the key of an entry of role in b
// that TrustedCAs(b, role, t) returns: active, next, or draining before its
// trusted_until. For the host role that is the set a host agent accepts a
// host certificate from, and the set keyroster's known_hosts lines name
// (03-13). A nil b or key, and an entry whose key does not parse, give
// false.
func CAKeyTrustedAt(b *Bundle, role string, key ssh.PublicKey, t time.Time) bool {
	if b == nil || key == nil {
		return false
	}
	want := key.Marshal()
	for _, ca := range TrustedCAs(b, role, t) {
		if pub, err := ParseKey(ca.Key); err == nil && bytes.Equal(pub.Marshal(), want) {
			return true
		}
	}
	return false
}

// UserCAKeysFile is the agent's user_ca_keys for b at t (03-12c): one
// FormatKey line and a newline per entry of TrustedCAs(b, user, t), then
// of TrustedCAs(b, machine, t), and nothing else. The file holds plain key
// lines only, because TrustedUserCAKeys takes no options and one line that
// sshd cannot parse hides every CA after it. A key that does not parse is
// an error, never a shorter file, since a skipped key narrows. A draining
// entry is carried unchanged by checkCATransitions, which refuses every
// change to it except an emergency's retire (03-13).
func UserCAKeysFile(b *Bundle, t time.Time) ([]byte, error) {
	return UserCAKeysFileExcept(b, t, nil)
}

// UserCAKeysFileExcept is UserCAKeysFile without the entries for which
// skip, when it is not nil, is true (03-12c): the agent passes its drop
// latch.
func UserCAKeysFileExcept(b *Bundle, t time.Time, skip func(CAEntry) bool) ([]byte, error) {
	var w strings.Builder
	for _, role := range []string{RoleUser, RoleMachine} {
		for _, ca := range TrustedCAs(b, role, t) {
			if skip != nil && skip(ca) {
				continue
			}
			pub, err := ParseKey(ca.Key)
			if err != nil {
				return nil, fmt.Errorf("the bundle's %s CA key generation %d: %w", role, ca.Generation, err)
			}
			w.WriteString(FormatKey(pub) + "\n")
		}
	}
	return []byte(w.String()), nil
}

// DrainMargin is how long, in seconds, a switch's trusted_until must lie
// past the end of what it covers (03-12e): past the floor's longest
// possible certificate here, and past every logged certificate of the
// draining key in the signer's install binding. It equals krl.PruneMargin,
// which internal/krl's tests assert, since trust cannot import krl.
const DrainMargin = 300

// MaxDrainAllowance is the largest allowance a switch may add to its floor
// (03-12e).
const MaxDrainAllowance = 7 * 24 * time.Hour

// DrainFloor is the earliest trusted_until a switch issued at issuedAt may
// carry (03-12e): the Unix seconds of issuedAt plus the larger of ttlPrev
// and ttlNext plus DrainMargin. The chain rule, BuildSuccessor and the
// ceremony's printed advice all take the floor from here. An issuedAt that
// does not parse or lies before 1970, and a sum that would overflow, are
// errors, never a wrapped value.
func DrainFloor(issuedAt string, ttlPrev, ttlNext uint64) (uint64, error) {
	t, err := time.Parse(TimeFormat, issuedAt)
	if err != nil {
		return 0, fmt.Errorf("issued_at %q: %w", issuedAt, err)
	}
	if t.Unix() < 0 {
		return 0, fmt.Errorf("issued_at %s is before 1970", issuedAt)
	}
	floor := uint64(t.Unix()) //nolint:gosec // G115: not before 1970, checked above
	for _, add := range []uint64{max(ttlPrev, ttlNext), DrainMargin} {
		if floor > math.MaxUint64-add {
			return 0, fmt.Errorf("issued_at %s plus %d s overflows", issuedAt, add)
		}
		floor += add
	}
	return floor, nil
}

// RoleMaxTTL returns the max_ttl_seconds of role's CA profile in p, and
// false when p has none (03-12e).
func RoleMaxTTL(p *Policy, role string) (uint64, bool) {
	if p == nil {
		return 0, false
	}
	for _, prof := range p.CAProfiles {
		if prof.Role == role {
			return prof.MaxTTLSeconds, true
		}
	}
	return 0, false
}

// checkCATransitions is the chain rule for CA entries (03-12b). Entries
// are never removed, so next lists every generation prev lists, and for
// each of user, host and machine, compared by generation, next may differ
// from prev in at most one of these ways:
//
//   - not at all;
//   - one entry is added, in state next, at a generation above every
//     generation the role has in prev (retired ones included), while the
//     role has no next entry in prev, with a key that equals no key of
//     prev (any CA entry in any state, the ops key, the log key, any root
//     key) and no key added for another role in this successor;
//   - one next entry becomes retired (an abort) with every other field
//     unchanged;
//   - the switch (03-12e): the role's next entry becomes active and its
//     active entry becomes draining with a trusted_until at or above the
//     switch floor, every other field of both unchanged, counted as one
//     change. The floor is DrainFloor of next's issued_at and the larger
//     of the role's max_ttl_seconds in prevPol and in nextPol: issued_at
//     plus that TTL plus DrainMargin, which is the KRL prune margin, so a
//     certificate issued at the ceremony's clock under either policy is
//     dead on every host before the key it was signed by stops being
//     trusted. An issued_at or a trusted_until before 1970 is refused (the
//     floor cannot be computed), never converted to a wrapped value.
//   - an emergency (03-13): the role's active entry becomes retired,
//     exactly one entry becomes active (the role's next entry with every
//     other field unchanged, or one new entry at a generation above every
//     generation the role has in prev, with a key that equals no key of
//     prev and no key added for another role), and every other entry of
//     the role becomes retired, a draining one without its trusted_until;
//     nothing else is added and nothing is removed. It is one change of the
//     role and reads no time field.
//
// Anything else is ErrVersionChain naming the role and the generation. The
// count of a role's changes is checked before any addition's own
// conditions, so a role with two changes always reports the count. A
// draining entry, once made, changes only in an emergency: its
// trusted_until is immutable and it never becomes active again. After the
// CA roles it runs checkOnlineKeyTransitions, the rule for the ops and log
// entries, on the same key sets (03-13b).
// checkSuccessorChain runs it for the signer, every agent, audit, root
// sign --prev and trust verify --prev; the client commands that only
// verify a served bundle against the pins run no chain rule. prevPol and
// nextPol are prev's and next's policies. Both bundles must already be
// structurally valid.
func checkCATransitions(prev, next *Bundle, prevPol, nextPol *Policy) error {
	prevKeys := map[string]bool{}
	addKey := func(where, key string) error {
		pub, err := ParseKey(key)
		if err != nil {
			return fmt.Errorf("%w: previous bundle %s: %w", ErrInvalid, where, err)
		}
		prevKeys[string(pub.Marshal())] = true
		return nil
	}
	for _, ca := range prev.CAs {
		if err := addKey("CA "+ca.Role, ca.Key); err != nil {
			return err
		}
	}
	if err := addKey("ops key", prev.OpsKey.Key); err != nil {
		return err
	}
	if err := addKey("log key", prev.Log.Key); err != nil {
		return err
	}
	for _, rk := range prev.Root.Keys {
		if err := addKey("root key", rk.Key); err != nil {
			return err
		}
	}
	added := map[string]bool{}
	for _, role := range caRoles {
		if err := checkRoleTransition(role, prev, next, prevPol, nextPol, prevKeys, added); err != nil {
			return err
		}
	}
	return checkOnlineKeyTransitions(prev, next, prevKeys, added)
}

// checkRoleTransition applies checkCATransitions's rule to one role. added
// collects the keys this successor adds, across roles.
func checkRoleTransition(role string, prev, next *Bundle, prevPol, nextPol *Policy, prevKeys, added map[string]bool) error {
	refuse := func(gen uint32, reason string) error {
		return fmt.Errorf("%w: CA %s generation %d: %s", ErrVersionChain, role, gen, reason)
	}
	var after []CAEntry
	for _, ca := range next.CAs {
		if ca.Role == role {
			after = append(after, ca)
		}
	}
	// The emergency (03-13) is tried first: prev's active entry reappears
	// with only its state set to retired, which no other change allows. The
	// branch decides the whole role.
	if pa := roleEntry(prev.CAs, role, "active"); pa >= 0 {
		retired := prev.CAs[pa]
		retired.State = "retired"
		if slices.Contains(after, retired) {
			return checkRoleEmergency(role, prev, after, prevKeys, added, refuse)
		}
	}
	// Each entry of prev is matched with next's entry of the same
	// generation, an identical one first, so that a successor that repeats
	// a generation (which Validate refuses before this rule runs in
	// production) shows as an addition, not as a change. What is left of
	// next is added.
	used := make([]bool, len(after))
	var changes []uint32
	// The switch (03-12e) is matched first: prev's next entry must reappear
	// as active and prev's active entry as draining with a trusted_until,
	// every other field of both unchanged. The pair is one change of the
	// role; every other entry still has to match below.
	switched := map[int]bool{}
	if pn, pa := roleEntry(prev.CAs, role, "next"), roleEntry(prev.CAs, role, "active"); pn >= 0 && pa >= 0 {
		activated := prev.CAs[pn]
		activated.State = "active"
		jn, ja := -1, -1
		for j, cur := range after {
			switch {
			case jn < 0 && cur == activated:
				jn = j
			case ja < 0 && cur.State == "draining" && cur.TrustedUntil != "":
				drained := cur
				drained.State, drained.TrustedUntil = "active", ""
				if drained == prev.CAs[pa] {
					ja = j
				}
			}
		}
		if jn >= 0 && ja >= 0 {
			if reason := switchFloorReason(role, next.IssuedAt, after[ja].TrustedUntil, prevPol, nextPol); reason != "" {
				return refuse(after[ja].Generation, reason)
			}
			used[jn], used[ja] = true, true
			switched[pn], switched[pa] = true, true
			changes = append(changes, prev.CAs[pa].Generation)
		}
	}
	match := func(old CAEntry) int {
		for _, identical := range []bool{true, false} {
			for j, cur := range after {
				if !used[j] && cur.Generation == old.Generation && (!identical || cur == old) {
					used[j] = true
					return j
				}
			}
		}
		return -1
	}
	var maxGen uint32
	hasNext := false
	for i, old := range prev.CAs {
		if old.Role != role {
			continue
		}
		maxGen = max(maxGen, old.Generation)
		if old.State == "next" {
			hasNext = true
		}
		if switched[i] {
			continue
		}
		j := match(old)
		if j < 0 {
			return refuse(old.Generation, "an entry is removed")
		}
		cur := after[j]
		if cur == old {
			continue
		}
		aborted := old
		aborted.State = "retired"
		if old.State != "next" || cur != aborted {
			return refuse(old.Generation, "an entry changes (only a next entry may become retired)")
		}
		changes = append(changes, old.Generation)
	}
	var additions []CAEntry
	for j, ca := range after {
		if !used[j] {
			additions = append(additions, ca)
			changes = append(changes, ca.Generation)
		}
	}
	if len(changes) > 1 {
		return refuse(slices.Min(changes), "more than one change for this role")
	}
	for _, ca := range additions {
		if ca.State != "next" {
			return refuse(ca.Generation, "a new entry must be next")
		}
		if hasNext {
			return refuse(ca.Generation, "the role already has a next entry")
		}
		if ca.Generation <= maxGen {
			return refuse(ca.Generation, "the generation is not above every earlier generation of the role")
		}
		pub, err := ParseKey(ca.Key)
		if err != nil {
			return fmt.Errorf("%w: CA %s generation %d: %w", ErrInvalid, role, ca.Generation, err)
		}
		k := string(pub.Marshal())
		if prevKeys[k] {
			return refuse(ca.Generation, "the key equals a key of the previous bundle")
		}
		if added[k] {
			return refuse(ca.Generation, "the key is added twice in this successor")
		}
		added[k] = true
	}
	return nil
}

// checkRoleEmergency is the emergency branch of checkRoleTransition for
// role (03-13), entered when prev's active entry of the role reappears in
// after, next's entries of the role, with only its state set to retired.
// In this order: after holds exactly one active entry; every generation of
// the role in prev is still there; the active entry, when its generation is
// in prev, is prev's next entry with only the state changed; every other
// entry of prev reappears retired (a draining one without its
// trusted_until); and nothing is new but the active entry, which then needs
// a generation above the role's in prev and a key that is neither in
// prevKeys nor in added. Its key goes into added.
func checkRoleEmergency(role string, prev *Bundle, after []CAEntry, prevKeys, added map[string]bool, refuse func(uint32, string) error) error {
	pa := roleEntry(prev.CAs, role, "active")
	active, actives := -1, 0
	for j, cur := range after {
		if cur.State == "active" {
			if active < 0 {
				active = j
			}
			actives++
		}
	}
	if actives != 1 {
		return refuse(prev.CAs[pa].Generation, "an emergency needs exactly one active entry for the role")
	}
	var maxGen uint32
	for _, old := range prev.CAs {
		if old.Role != role {
			continue
		}
		maxGen = max(maxGen, old.Generation)
		if !slices.ContainsFunc(after, func(c CAEntry) bool { return c.Generation == old.Generation }) {
			return refuse(old.Generation, "an entry is removed")
		}
	}
	used := make([]bool, len(after))
	promoted := -1
	if active >= 0 { // always, past the check above
		cur := after[active]
		for i, old := range prev.CAs {
			if old.Role != role || old.Generation != cur.Generation {
				continue
			}
			want := old
			want.State = "active"
			if old.State != "next" || cur != want {
				return refuse(cur.Generation, "in an emergency the new active entry is the role's next entry or a new generation")
			}
			promoted = i
			used[active] = true
			break
		}
	}
	for i, old := range prev.CAs {
		if old.Role != role || i == promoted {
			continue
		}
		want := old
		want.State, want.TrustedUntil = "retired", ""
		j := slices.IndexFunc(after, func(c CAEntry) bool { return c.Generation == old.Generation })
		if j < 0 || after[j] != want {
			return refuse(old.Generation, "in an emergency every other entry of the role becomes retired")
		}
		used[j] = true
	}
	for j, e := range after {
		if used[j] {
			continue
		}
		if j != active {
			return refuse(e.Generation, "an emergency adds no entry but its new active one")
		}
		if e.Generation <= maxGen {
			return refuse(e.Generation, "the generation is not above every earlier generation of the role")
		}
		pub, err := ParseKey(e.Key)
		if err != nil {
			return fmt.Errorf("%w: CA %s generation %d: %w", ErrInvalid, role, e.Generation, err)
		}
		key := string(pub.Marshal())
		if prevKeys[key] {
			return refuse(e.Generation, "the key equals a key of the previous bundle")
		}
		if added[key] {
			return refuse(e.Generation, "the key is added twice in this successor")
		}
		added[key] = true
	}
	return nil
}

// switchFloorReason is the reason a switch of role issued at issuedAt
// whose draining entry ends at trustedUntil is refused, or "" (03-12e).
func switchFloorReason(role, issuedAt, trustedUntil string, prevPol, nextPol *Policy) string {
	const noFloor = "the switch floor cannot be computed: "
	ttlPrev, okPrev := RoleMaxTTL(prevPol, role)
	ttlNext, okNext := RoleMaxTTL(nextPol, role)
	if !okPrev || !okNext {
		return noFloor + "a policy has no " + role + " profile"
	}
	floor, err := DrainFloor(issuedAt, ttlPrev, ttlNext)
	if err != nil {
		return noFloor + err.Error()
	}
	end, err := time.Parse(TimeFormat, trustedUntil)
	if err != nil {
		return noFloor + fmt.Sprintf("trusted_until %q: %v", trustedUntil, err)
	}
	if end.Unix() < 0 {
		return noFloor + "trusted_until " + trustedUntil + " is before 1970"
	}
	return switchFloorRefusal(floor, uint64(end.Unix())) //nolint:gosec // G115: not before 1970, checked above
}

// switchFloorRefusal is the pure rule of the switch floor (03-12e): ""
// when trustedUntil is at or above floor, both Unix seconds, and the
// refusal's reason otherwise.
func switchFloorRefusal(floor, trustedUntil uint64) string {
	if trustedUntil >= floor {
		return ""
	}
	return fmt.Sprintf("trusted_until %s is before the switch floor %s (issued_at plus the larger max_ttl_seconds of the two policies plus 300 s)",
		unixFormat(trustedUntil), unixFormat(floor))
}

// unixFormat renders Unix seconds u in TimeFormat, or as decimal seconds
// when u is beyond what time.Unix takes (03-12e).
func unixFormat(u uint64) string {
	if u > math.MaxInt64 {
		return fmt.Sprintf("%d s after 1970", u)
	}
	return time.Unix(int64(u), 0).UTC().Format(TimeFormat)
}

// roleEntry returns the index in cas of the first entry of role in state,
// or -1 (03-12e).
func roleEntry(cas []CAEntry, role, state string) int {
	return slices.IndexFunc(cas, func(c CAEntry) bool { return c.Role == role && c.State == state })
}
