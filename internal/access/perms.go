// Package access defines the service's own (reserved) permissions, the policy
// rules about who may grant and manage them, and the middleware that guards
// routes with them.
package access

import (
	"errors"
	"strings"
	"unicode"
)

// Reserved control-plane permissions. Every tenant is seeded with these rows.
const (
	PrinciplesRead   = "authz:principles:read"
	PrinciplesWrite  = "authz:principles:write"
	KeysWrite        = "authz:keys:write"
	PermissionsRead  = "authz:permissions:read"
	PermissionsWrite = "authz:permissions:write"
	Check            = "authz:check" // gates POST /check

	// Platform permissions exist only in the root tenant.
	TenantsWrite = "platform:tenants:write"
)

const (
	tenantPrefix   = "authz:"
	platformPrefix = "platform:"
)

var tenantReserved = []string{
	PrinciplesRead, PrinciplesWrite, KeysWrite,
	PermissionsRead, PermissionsWrite, Check,
}

// SeededPermissions lists the reserved permissions a new tenant must be
// created with. platform:* is seeded for the root tenant only; because
// ValidateDefinable stops anyone defining reserved names, that makes the
// database itself the guarantee that platform:* cannot exist elsewhere.
func SeededPermissions(root bool) []string {
	out := append([]string(nil), tenantReserved...)
	if root {
		out = append(out, TenantsWrite)
	}
	return out
}

// IsReserved reports whether name is in a namespace owned by the service.
func IsReserved(name string) bool {
	return strings.HasPrefix(name, tenantPrefix) || strings.HasPrefix(name, platformPrefix)
}

var (
	ErrReservedNamespace = errors.New("permission names starting with authz: or platform: are reserved")
	ErrInvalidName       = errors.New("permission name must be 1-128 characters with no whitespace, control characters or '/'")
)

// ValidateDefinable checks that a tenant may define a permission with this name.
func ValidateDefinable(name string) error {
	if name == "" || len(name) > 128 || strings.ContainsRune(name, '/') ||
		strings.IndexFunc(name, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0 {
		return ErrInvalidName
	}
	if IsReserved(name) {
		return ErrReservedNamespace
	}
	return nil
}
