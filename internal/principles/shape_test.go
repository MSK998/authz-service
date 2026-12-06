package principles_test

import (
	"encoding/json"
	"reflect"
	"sort"
	"testing"

	"github.com/MSK998/authz-service/internal/access"
)

// TestPrincipleResponseShape pins the API contract: every endpoint that
// returns a principle returns the same flat object, with permissions inside it
// and always an array (never null), and nothing else.
func TestPrincipleResponseShape(t *testing.T) {
	e := newEnv(t)
	e.tenant("x", false)
	e.definePermission("x", "statements:read")
	e.definePermission("x", "statements:write")
	e.principle("x", "admin", access.PrinciplesRead, access.PrinciplesWrite)

	wantKeys := []string{"created_at", "permissions", "subject"}
	check := func(label string, raw []byte, subject string, perms []string) {
		t.Helper()
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(raw, &obj); err != nil {
			t.Fatalf("%s: %v in %s", label, err, raw)
		}
		keys := make([]string, 0, len(obj))
		for k := range obj {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		if !reflect.DeepEqual(keys, wantKeys) {
			t.Fatalf("%s: keys = %v, want %v (%s)", label, keys, wantKeys, raw)
		}
		var got struct {
			Subject     string   `json:"subject"`
			Permissions []string `json:"permissions"`
		}
		json.Unmarshal(raw, &got)
		if string(obj["permissions"]) == "null" {
			t.Fatalf("%s: permissions is null, want an array", label)
		}
		if got.Subject != subject || !reflect.DeepEqual(append([]string{}, got.Permissions...), perms) {
			t.Fatalf("%s: got %+v, want %s %v", label, got, subject, perms)
		}
	}

	rec := e.do("x", "admin", "POST", "/principles", `{"subject":"alice","permissions":["statements:read"]}`)
	if rec.Code != 201 {
		t.Fatalf("create = %d %s", rec.Code, rec.Body)
	}
	check("POST", rec.Body.Bytes(), "alice", []string{"statements:read"})

	rec = e.do("x", "admin", "POST", "/principles", `{"subject":"bob"}`)
	if rec.Code != 201 {
		t.Fatalf("create bob = %d %s", rec.Code, rec.Body)
	}
	check("POST without permissions", rec.Body.Bytes(), "bob", []string{})

	check("GET", e.do("x", "admin", "GET", "/principles/alice", "").Body.Bytes(), "alice", []string{"statements:read"})
	check("GET no grants", e.do("x", "admin", "GET", "/principles/bob", "").Body.Bytes(), "bob", []string{})

	rec = e.do("x", "admin", "PUT", "/principles/alice", `{"permissions":["statements:write","statements:read"]}`)
	if rec.Code != 200 {
		t.Fatalf("update = %d %s", rec.Code, rec.Body)
	}
	check("PUT", rec.Body.Bytes(), "alice", []string{"statements:read", "statements:write"}) // sorted, not request order

	// The list returns the same objects, permissions included and sorted.
	var list []json.RawMessage
	if err := json.Unmarshal(e.do("x", "admin", "GET", "/principles", "").Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if len(list) != 3 {
		t.Fatalf("list has %d entries, want 3", len(list))
	}
	check("list[0]", list[0], "admin", []string{access.PrinciplesRead, access.PrinciplesWrite})
	check("list[1]", list[1], "alice", []string{"statements:read", "statements:write"})
	check("list[2]", list[2], "bob", []string{})

	// The old request field is not accepted as the subject.
	if c := e.do("x", "admin", "POST", "/principles", `{"principle":"carol"}`).Code; c != 400 {
		t.Fatalf(`create with old "principle" field = %d, want 400`, c)
	}
}
