// groupshash_test.go pins Hash to literal values: they are persisted in
// kubectl grants and key informers, so any change would break both.
package groupshash

import "testing"

func TestHash_PinnedValues(t *testing.T) {
	const (
		empty = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
		three = "b7aaded0bce9d4a9ec95a3e2b5cf03df37f91908d90182d04bf5dd215423ee65"
		ab    = "59b271ae1bbcb1d31d41929817f4b16fb439eb4f31520b5ad1d5ce98920a7138"
	)
	for name, test := range map[string]struct {
		groups []string
		want   string
	}{
		"nil":                {nil, empty},
		"empty":              {[]string{}, empty},
		"three, sorted":      {[]string{"admins", "developers", "users"}, three},
		"three, other order": {[]string{"users", "admins", "developers"}, three},
		"a and b":            {[]string{"a", "b"}, ab},
	} {
		if got := Hash(test.groups); got != test.want {
			t.Errorf("%s: Hash = %s, want %s", name, got, test.want)
		}
	}
	if Hash([]string{"a", "b"}) == Hash([]string{"ab"}) {
		t.Error("the NUL separator must tell [a b] from [ab]")
	}
}

func TestHash_InputNotModified(t *testing.T) {
	groups := []string{"c", "b", "a"}
	_ = Hash(groups)
	if groups[0] != "c" || groups[1] != "b" || groups[2] != "a" {
		t.Fatalf("groups modified: %v", groups)
	}
}
