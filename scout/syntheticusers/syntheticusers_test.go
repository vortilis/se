// syntheticusers_test.go pins the users' values byte for byte (they are in the
// clusters' bindings and the API server's refusals) and the predicate.
package syntheticusers

import "testing"

func TestValuesAreFixed(t *testing.T) {
	if AccessReviewUser != "vorpilot:namespace-scope" || InformerGroupsetUser != "vorpilot:groupset" {
		t.Fatalf("synthetic users changed: %q, %q", AccessReviewUser, InformerGroupsetUser)
	}
}

func TestIs(t *testing.T) {
	for user, want := range map[string]bool{
		"vorpilot:namespace-scope": true, "vorpilot:groupset": true,
		"": false, "alice@example.com": false, "vorpilot:other": false,
	} {
		if got := Is(user); got != want {
			t.Errorf("Is(%q) = %v, want %v", user, got, want)
		}
	}
}
