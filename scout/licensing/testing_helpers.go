// testing_helpers.go provides helpers for creating LicenseManager instances
// with preconfigured plans. Used by other packages' unit tests that need
// a LicenseManager returning a specific plan without loading real license files.
package licensing

// NewManagerForTest creates a LicenseManager with the given plan pre-loaded.
// The manager has StateActive and the specified plan, no real file or key needed.
// Intended for unit tests in other packages (e.g., kubernetes impersonation tests).
func NewManagerForTest(plan Plan) *LicenseManager {
	m := &LicenseManager{
		state: StateActive,
		current: &LicenseData{
			Plan: plan,
		},
	}
	return m
}

// NewSeatCappedManagerForTest is NewManagerForTest whose license caps OIDC seats
// at maxUsers — for tests of where the seat limit reaches.
func NewSeatCappedManagerForTest(plan Plan, maxUsers int) *LicenseManager {
	m := NewManagerForTest(plan)
	m.current.MaxUsers = &maxUsers
	return m
}

// NewInactiveManagerForTest creates a LicenseManager that carries the given plan
// but is pinned to a non-active state (StateInvalid → IsActive()==false). For
// tests that must exercise the entitled-guard: a manager holding a plan yet
// granting nothing (a stale/expired license that must NOT unlock
// impersonation). NewManagerForTest (always StateActive) cannot express this.
func NewInactiveManagerForTest(plan Plan) *LicenseManager {
	m := &LicenseManager{
		state: StateInvalid,
		current: &LicenseData{
			Plan: plan,
		},
	}
	return m
}
