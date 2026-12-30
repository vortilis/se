// Package adminvars is the registry behind the Admins area "Global variables"
// tab: which environment variables of the hub Scout process an admin may see —
// the core's settings (core_rows.go) and the extension's own sections — how each
// is described, and how the effective value, the Scout default and "set in the
// environment" / "adjusted" are worked out. The hub serves it to admins through
// this extension's HubAdminService (ListGlobalVariables).
//
// The registry is an allowlist. Every other variable a loader reads is listed
// with its reason in a hidden list — the core's in core_rows_hidden_test.go,
// a section's next to its loader's tests — and a completeness test fails on a
// variable in neither. A shown variable is typed (duration, int, bool, enum,
// group list or identifier): no free-form string, path or address is ever
// shown.
//
// Adding a shown variable: a typed row with a plain-language description (core
// settings in core_rows.go, a section's in its admin_vars.go), and its chart
// keys in frontend/features/admin/admin-variables.json — the page
// says how each one is set, and a test of the chart checks the
// map covers exactly the shown variables.
package adminvars

import (
	"net/url"
	"strconv"
	"strings"
	"time"

	"vortilis.com/vorpilot/internal/config"
	sescoutv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/v1"
)

// Kind is the type of a shown variable, which bounds what its value may look
// like.
type Kind string

// Kinds of shown variables.
const (
	Duration   Kind = "duration"
	Int        Kind = "int"
	Bool       Kind = "bool"
	Enum       Kind = "enum"
	GroupList  Kind = "group-list"
	Identifier Kind = "identifier"
)

// Hidden replaces an identifier value that looks like a credential or an
// address.
const Hidden = "(hidden)"

// Var describes one shown variable.
type Var struct {
	Name      string
	Group     string
	Important bool
	Kind      Kind
	// Allowed lists the values of an enum.
	Allowed     []string
	Description string
	// Value renders the effective value from the core's loaded config, in the
	// form Normalize gives a raw value. Only the core's rows have it; a row of
	// a section the extension loads is built with NewRow.
	Value func(*config.Config) string
	// Normalize turns a raw environment value into the form the loader would
	// use; nil normalizes by Kind. A raw value whose normal form differs from
	// the effective value was clamped or rejected: "adjusted".
	Normalize func(raw string) string
	// SetWhenEmpty: the loader looks the variable up, so an empty value is set
	// (no prefix, no viewer groups). Otherwise an empty value means unset.
	SetWhenEmpty bool
}

// Row is one shown variable resolved for this process. Var is kept as a
// field, not embedded: its Value is the renderer, this Value the result.
type Row struct {
	Var          Var
	Value        string
	DefaultValue string
	// InEnvironment: the variable is set in the process environment.
	InEnvironment bool
	// Adjusted: it is set, but the effective value is another one.
	Adjusted bool
}

// NewRow resolves a row of a section the extension loads itself. value and
// defaultValue are rendered the way Normalize gives a raw value (defaultValue
// empty when unknown); v.Value is not used and may be nil.
func NewRow(v Var, env config.EnvSource, value, defaultValue string) Row {
	return v.resolve(env, value, defaultValue)
}

// resolve builds the row from the effective value and the default, both in
// the form Normalize gives a raw value (defaultValue empty when unknown).
func (v Var) resolve(env config.EnvSource, value, defaultValue string) Row {
	resolved := Row{Var: v, Value: v.display(value), DefaultValue: v.display(defaultValue)}
	if raw, ok := env(v.Name); ok && (raw != "" || v.SetWhenEmpty) {
		resolved.InEnvironment = true
		resolved.Adjusted = v.normalize(raw) != value
	}
	return resolved
}

func (v Var) normalize(raw string) string {
	if v.Normalize != nil {
		return v.Normalize(raw)
	}
	switch v.Kind {
	case Duration:
		d, err := time.ParseDuration(raw)
		if err != nil {
			return ""
		}
		return d.String()
	case Int:
		n, err := strconv.Atoi(raw)
		if err != nil {
			return ""
		}
		return strconv.Itoa(n)
	case Bool:
		b, err := strconv.ParseBool(raw)
		if err != nil {
			return ""
		}
		return strconv.FormatBool(b)
	case GroupList:
		return strings.Join(splitGroups(raw), ",")
	default:
		return raw
	}
}

// splitGroups parses a comma-separated group list the way the loaders do,
// dropping blank entries.
func splitGroups(value string) []string {
	groups := []string{}
	for _, part := range strings.Split(value, ",") {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			groups = append(groups, trimmed)
		}
	}
	return groups
}

// display applies the identifier rule at the moment a value is shown, not
// only in a test: an identifier is a claim name or a group prefix, and one
// that reads like a credential or an address is hidden.
func (v Var) display(value string) string {
	if v.Kind == Identifier && identifierLooksSensitive(value) {
		return Hidden
	}
	return value
}

// identifierLooksSensitive: a URL with userinfo or a port; else anything
// holding an @ or text after a colon (host:port, user:password). A prefix
// ending in a colon ("vorpilot:", "oidc:") and a claim such as
// https://example.com/groups stay visible.
func identifierLooksSensitive(value string) bool {
	if strings.Contains(value, "://") {
		parsed, err := url.Parse(value)
		return err != nil || parsed.User != nil || parsed.Port() != ""
	}
	if strings.Contains(value, "@") {
		return true
	}
	colon := strings.Index(value, ":")
	return colon >= 0 && colon < len(value)-1
}

// Response is the ListGlobalVariables answer of rows on replica.
func Response(rows []Row, replica string) *sescoutv1.ListGlobalVariablesResponse {
	resp := &sescoutv1.ListGlobalVariablesResponse{Replica: replica}
	for _, v := range rows {
		resp.Variables = append(resp.Variables, &sescoutv1.GlobalVariable{
			Name:          v.Var.Name,
			Group:         v.Var.Group,
			Description:   v.Var.Description,
			Kind:          string(v.Var.Kind),
			Important:     v.Var.Important,
			AllowedValues: v.Var.Allowed,
			Value:         v.Value,
			DefaultValue:  v.DefaultValue,
			InEnvironment: v.InEnvironment,
			Adjusted:      v.Adjusted,
		})
	}
	return resp
}

// Value renderers of the core's rows.

func durationValue(get func(*config.Config) time.Duration) func(*config.Config) string {
	return func(c *config.Config) string { return get(c).String() }
}

func intValue(get func(*config.Config) int) func(*config.Config) string {
	return func(c *config.Config) string { return strconv.Itoa(get(c)) }
}

func boolValue(get func(*config.Config) bool) func(*config.Config) string {
	return func(c *config.Config) string { return strconv.FormatBool(get(c)) }
}
