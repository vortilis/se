// rules.go holds the registry's rules — no secret, path or address is ever
// shown — and the merge that places the rows of the extension's sections
// after the core's rows of their group.
package adminvars

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// forbiddenShownName: names that hint at a secret, a file or an address.
var forbiddenShownName = regexp.MustCompile(
	`KEY|SECRET|PASSWORD|SALT|_CA(_|$)|_FILE|_PATH|_DIR|_ADDRESS|_URL|_ENDPOINT|_HOST$|_SERVER_NAME|_ISSUER|_AUDIENCE|_HEADER|_NAMESPACE$|_SERVICE_ACCOUNT|^SCOUT_DEBUG_`)

var looksLikeAddress = regexp.MustCompile(`://|:\d+$`)

// issueNumber means nothing to the administrator who reads the page.
var issueNumber = regexp.MustCompile(`#\d+`)

var kinds = []Kind{Duration, Int, Bool, Enum, GroupList, Identifier}

// Check applies the registry's rules to resolved rows: a name that hints at no
// secret, file or address, a known kind (only an enum lists allowed values,
// and its default is one of them), a default that does not look like an
// address, identifiers only for claims and the group prefix, a named group and
// a plain description. It reports every broken rule.
func Check(rows []Row) error {
	var errs []error
	for _, row := range rows {
		errs = append(errs, checkName(row.Var)...)
		errs = append(errs, checkKind(row)...)
		errs = append(errs, checkText(row.Var)...)
	}
	return errors.Join(errs...)
}

// checkName: no secret, token, file or address in the name. A token TTL and
// the count of installations a token allows are not secrets.
func checkName(v Var) []error {
	var errs []error
	if forbiddenShownName.MatchString(v.Name) {
		errs = append(errs, fmt.Errorf("%s matches a forbidden name pattern", v.Name))
	}
	if strings.Contains(v.Name, "TOKEN") && !strings.HasSuffix(v.Name, "_TTL") && !strings.HasSuffix(v.Name, "_INSTALLATIONS") {
		errs = append(errs, fmt.Errorf("%s names a token", v.Name))
	}
	return errs
}

// checkKind: a known kind, allowed values for an enum only, and a default that
// fits the kind.
func checkKind(row Row) []error {
	v := row.Var
	var errs []error
	if !slices.Contains(kinds, v.Kind) {
		errs = append(errs, fmt.Errorf("%s has unknown kind %q", v.Name, v.Kind))
	}
	if (v.Kind == Enum) != (len(v.Allowed) > 0) {
		errs = append(errs, fmt.Errorf("%s: only an enum lists allowed values", v.Name))
	}
	if v.Kind == Enum && !slices.Contains(v.Allowed, row.DefaultValue) {
		errs = append(errs, fmt.Errorf("%s: default %q is not an allowed value", v.Name, row.DefaultValue))
	}
	if v.Kind != Identifier && looksLikeAddress.MatchString(row.DefaultValue) {
		errs = append(errs, fmt.Errorf("%s: default %q looks like an address", v.Name, row.DefaultValue))
	}
	if v.Kind == Identifier && v.Name != "SCOUT_IMPERSONATE_GROUP_PREFIX" && !strings.HasSuffix(v.Name, "_CLAIM") {
		errs = append(errs, fmt.Errorf("%s: identifier is kept for claims and the group prefix", v.Name))
	}
	return errs
}

// checkText: a named group — a core group exactly, or one of the extension's
// own that is not a misspelled core group (case, surrounding spaces) — and a
// plain description, neither with an issue number.
func checkText(v Var) []error {
	var errs []error
	switch {
	case strings.TrimSpace(v.Group) == "":
		errs = append(errs, fmt.Errorf("%s needs a group", v.Name))
	case strings.TrimSpace(v.Group) != v.Group:
		errs = append(errs, fmt.Errorf("%s: group %q has surrounding spaces", v.Name, v.Group))
	case !slices.Contains(coreGroups, v.Group) &&
		slices.ContainsFunc(coreGroups, func(core string) bool { return strings.EqualFold(core, v.Group) }):
		errs = append(errs, fmt.Errorf("%s: group %q differs from a core group only in case", v.Name, v.Group))
	}
	if strings.TrimSpace(v.Description) == "" {
		errs = append(errs, fmt.Errorf("%s needs a description", v.Name))
	}
	if issueNumber.MatchString(v.Description) || issueNumber.MatchString(v.Group) {
		errs = append(errs, fmt.Errorf("%s: description or group holds an issue number", v.Name))
	}
	return errs
}

// Merge returns the core's rows with extra ones, each placed after the last
// row of its group, in their own order. A group the core's rows do not name is
// the extension's own: its rows go before the core's last group (the page
// lists groups in the order of their rows), new groups in the order extra
// brings them. extra breaking Check, or naming a variable twice, is an error.
// The identifier rule is applied again to extra's values, so a row built
// without NewRow still hides a credential or an address.
func Merge(core, extra []Row) ([]Row, error) {
	if err := Check(extra); err != nil {
		return nil, err
	}
	seen := make(map[string]bool, len(core)+len(extra))
	for _, row := range core {
		seen[row.Var.Name] = true
	}
	lastGroup := ""
	if len(core) > 0 {
		lastGroup = core[len(core)-1].Var.Group
	}
	out := slices.Clone(core)
	for _, row := range extra {
		if seen[row.Var.Name] {
			return nil, fmt.Errorf("%s is listed twice", row.Var.Name)
		}
		seen[row.Var.Name] = true
		row.Value, row.DefaultValue = row.Var.display(row.Value), row.Var.display(row.DefaultValue)
		out = slices.Insert(out, mergePosition(out, row.Var.Group, lastGroup), row)
	}
	return out, nil
}

// mergePosition is where a row of group goes in rows: after the group's last
// row; for a group rows do not have yet, before the first row of lastGroup
// (the core's last group), or at the end without one.
func mergePosition(rows []Row, group, lastGroup string) int {
	for i := len(rows) - 1; i >= 0; i-- {
		if rows[i].Var.Group == group {
			return i + 1
		}
	}
	if lastGroup != "" && group != lastGroup {
		for i, row := range rows {
			if row.Var.Group == lastGroup {
				return i
			}
		}
	}
	return len(rows)
}
