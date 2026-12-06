package access

import (
	"errors"
	"fmt"
)

// ErrForbidden is returned when a policy rule forbids the caller's action. Its
// message is deliberately generic: it must not describe the target.
var ErrForbidden = errors.New("forbidden")

// Set is a set of permission names.
type Set map[string]struct{}

// ReservedOf returns the reserved permissions among perms.
func ReservedOf(perms []string) Set {
	s := Set{}
	for _, p := range perms {
		if IsReserved(p) {
			s[p] = struct{}{}
		}
	}
	return s
}

// CanGrant reports whether a caller whose reserved permissions are
// callerReserved may grant perm.
//
// Tenant-defined permissions (statements:read) can be granted by anyone
// allowed to write principles: an admin does not need to hold the permissions
// it hands out to its end users. Reserved permissions are the service's own
// power, so a caller can only grant ones it holds, which stops an admin
// minting itself more control.
func CanGrant(callerReserved Set, perm string) bool {
	if !IsReserved(perm) {
		return true
	}
	_, ok := callerReserved[perm]
	return ok
}

// CanManage reports whether a caller may act on a target principle (change its
// permissions, delete it, mint it a key). It may only if every reserved
// permission the target holds is also held by the caller. Without this, a
// caller could take over a more privileged principle by minting it a key,
// or strip its permissions, without ever "granting" anything.
func CanManage(callerReserved, targetReserved Set) bool {
	for p := range targetReserved {
		if _, ok := callerReserved[p]; !ok {
			return false
		}
	}
	return true
}

// Rule is a policy decision made inside a write's transaction, against
// permissions read in that same transaction: the caller's own, and the
// target principle's (nil when the write creates the target). Because both
// are read under the write lock, neither can change between the decision and
// the write. A Rule returns nil to allow, or an error wrapping ErrForbidden.
type Rule = func(callerPerms, targetPerms []string) error

// Holds requires the caller to hold perm. Routes check this before the
// handler runs too; repeating it here means a caller who loses perm while the
// request is in flight cannot still complete the write.
func Holds(perm string) Rule {
	return func(callerPerms, _ []string) error {
		for _, p := range callerPerms {
			if p == perm {
				return nil
			}
		}
		return ErrForbidden
	}
}

// Manage applies CanManage: the caller must hold every reserved permission
// the target holds.
func Manage(callerPerms, targetPerms []string) error {
	if !CanManage(ReservedOf(callerPerms), ReservedOf(targetPerms)) {
		return ErrForbidden
	}
	return nil
}

// GrantsAll applies CanGrant to each permission being granted.
func GrantsAll(perms []string) Rule {
	return func(callerPerms, _ []string) error {
		reserved := ReservedOf(callerPerms)
		for _, p := range perms {
			if !CanGrant(reserved, p) {
				return fmt.Errorf("%w: cannot grant %q", ErrForbidden, p)
			}
		}
		return nil
	}
}

// All allows only if every rule allows; the first refusal is returned.
func All(rules ...Rule) Rule {
	return func(callerPerms, targetPerms []string) error {
		for _, r := range rules {
			if err := r(callerPerms, targetPerms); err != nil {
				return err
			}
		}
		return nil
	}
}
