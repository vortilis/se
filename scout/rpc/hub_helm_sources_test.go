// hub_helm_sources_test.go covers HubHelmSourcesService over a fake store:
// non-admins and a hub without a guard are refused before the store is
// touched, the listing shows whether a password is stored but never the
// password, a name the values have is refused, the store's errors map to
// codes, a hub without a list refuses changes, and the Artifact Hub switch is
// set by admins only and locked while the values switch it on.
package rpc

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"vortilis.com/vorpilot/internal/core/helm/sources"
	sescoutv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/enterprise/helmsources"
	"vortilis.com/vorpilot/internal/enterprise/oidcconfig"
	"vortilis.com/vorpilot/internal/identity"
)

type fakeHelmSources struct {
	listing  helmsources.Listing
	internal bool
	saved    []helmsources.Change
	removed  []string
	hub      bool
	hubSet   []bool
	err      error
}

func (f *fakeHelmSources) List() helmsources.Listing { return f.listing }
func (f *fakeHelmSources) AllowsInternal() bool      { return f.internal }
func (f *fakeHelmSources) ArtifactHub() bool         { return f.hub }
func (f *fakeHelmSources) SetArtifactHub(_ context.Context, on bool) error {
	f.hubSet = append(f.hubSet, on)
	if f.err == nil {
		f.hub = on
	}
	return f.err
}
func (f *fakeHelmSources) Save(_ context.Context, change helmsources.Change) error {
	f.saved = append(f.saved, change)
	return f.err
}
func (f *fakeHelmSources) Remove(_ context.Context, name string) error {
	f.removed = append(f.removed, name)
	return f.err
}

var valuesSources = []sources.Source{{Name: "jetstack", Kind: sources.KindHTTP, URL: "https://charts.jetstack.io", CredentialsSecret: "jetstack-creds"}}

func TestHubHelmSourcesListing(t *testing.T) {
	store := &fakeHelmSources{internal: true, listing: helmsources.Listing{Loaded: true, Entries: []helmsources.Entry{
		{Name: "private", Kind: sources.KindHTTP, URL: "http://charts.svc", AllowInternal: true, Username: "u", Password: "example-password"},
		{Name: "jetstack", Kind: sources.KindHTTP, URL: "https://mirror.example.com"},
	}}}
	resp, err := NewHubHelmSourcesService(oidcconfig.ForAdminGroups("admins"), store, valuesSources, nil, nil).
		ListHubHelmSources(hubAdminCtx(), &sescoutv1.ListHubHelmSourcesRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Configured) != 1 || resp.Configured[0].CredentialsSecret != "jetstack-creds" {
		t.Fatalf("configured: %+v", resp.Configured)
	}
	added := resp.Added
	if len(added) != 2 || !added[0].HasPassword || !added[0].AllowInternal || added[0].Username != "u" || resp.Loading || !resp.AllowInternalPermitted {
		t.Fatalf("added: %+v", resp)
	}
	if added[0].Shadowed || !added[1].Shadowed {
		t.Fatalf("a values name shadows: %+v", added)
	}
	if text := fmt.Sprint(resp); strings.Contains(text, "example-password") {
		t.Fatalf("the password left Scout: %s", text)
	}
}

func TestHubHelmSourcesSave(t *testing.T) {
	store := &fakeHelmSources{}
	svc := NewHubHelmSourcesService(oidcconfig.ForAdminGroups("admins"), store, valuesSources, nil, newTestLogger(t))
	internal := &sescoutv1.SaveHubHelmSourceRequest{
		Name: " private ", Kind: "http", Url: "http://charts.svc", AllowInternal: true, Password: "p", SetPassword: true,
	}
	if _, err := svc.SaveHubHelmSource(hubAdminCtx(), internal); status.Code(err) != codes.InvalidArgument || len(store.saved) != 0 {
		t.Fatalf("allowInternal without the values' permission: %v", err)
	}
	store.internal = true
	store.listing = helmsources.Listing{Loaded: true, Entries: []helmsources.Entry{{Name: "private", Kind: sources.KindHTTP, URL: "http://charts.svc"}}}
	resp, err := svc.SaveHubHelmSource(hubAdminCtx(), internal)
	if err != nil || len(store.saved) != 1 {
		t.Fatalf("%v %+v", err, store.saved)
	}
	if len(resp.GetSources().GetAdded()) != 1 {
		t.Fatalf("the answer carries the list: %+v", resp)
	}
	if c := store.saved[0]; c.Entry.Name != "private" || c.Entry.Password != "p" || !c.SetPassword || !c.Entry.AllowInternal {
		t.Fatalf("change: %+v", c)
	}

	_, err = svc.SaveHubHelmSource(hubAdminCtx(), &sescoutv1.SaveHubHelmSourceRequest{Name: "jetstack", Kind: "http", Url: "https://x.example.com"})
	if status.Code(err) != codes.InvalidArgument || len(store.saved) != 1 {
		t.Fatalf("a values name: %v", err)
	}

	for want, storeErr := range map[codes.Code]error{
		codes.InvalidArgument:    fmt.Errorf("%w: bad", helmsources.ErrInvalid),
		codes.NotFound:           fmt.Errorf("%w: gone", helmsources.ErrNotFound),
		codes.FailedPrecondition: fmt.Errorf("%w: broken", helmsources.ErrUnreadable),
		codes.Unavailable:        errors.New("connection refused"),
	} {
		store.err = storeErr
		if _, err := svc.RemoveHubHelmSource(hubAdminCtx(), &sescoutv1.RemoveHubHelmSourceRequest{Name: "private"}); status.Code(err) != want {
			t.Errorf("%v: got %v", storeErr, err)
		}
	}
}

func TestHubHelmSourcesTriesASourceBeforeSavingIt(t *testing.T) {
	store := &fakeHelmSources{listing: helmsources.Listing{Loaded: true, Entries: []helmsources.Entry{
		{Name: "private", Kind: sources.KindHTTP, URL: "https://charts.example.com", Username: "u", Password: "stored-pw"},
	}}}
	var tried []sources.Source
	check := func(_ context.Context, source sources.Source) (sources.CheckResult, error) {
		tried = append(tried, source)
		if source.Password != "stored-pw" && source.Password != "new-pw" {
			return sources.CheckResult{}, &sources.StatusError{Code: 401}
		}
		return sources.CheckResult{Charts: 4}, nil
	}
	svc := NewHubHelmSourcesService(oidcconfig.ForAdminGroups("admins"), store, valuesSources, check, nil)

	// An edit without a new password is tried with the stored one.
	edit := &sescoutv1.SaveHubHelmSourceRequest{PreviousName: "private", Name: "private", Kind: "http", Url: "https://charts.example.com/", Username: "u"}
	if resp, err := svc.CheckHubHelmSource(hubAdminCtx(), edit); err != nil || resp.Error != "" || resp.Charts != 4 {
		t.Fatalf("stored password: %+v %v", resp, err)
	}
	// A wrong new password: not saved, the reason in the answer.
	wrong := &sescoutv1.SaveHubHelmSourceRequest{Name: "other", Kind: "http", Url: "https://other.example.com", Username: "u", Password: "bad", SetPassword: true}
	resp, err := svc.SaveHubHelmSource(hubAdminCtx(), wrong)
	if err != nil || resp.CheckError != "refused the credentials (401)" || len(store.saved) != 0 {
		t.Fatalf("failed check: %+v %v %d", resp, err, len(store.saved))
	}
	// Saved anyway: not tried.
	before := len(tried)
	wrong.SkipCheck = true
	if resp, err := svc.SaveHubHelmSource(hubAdminCtx(), wrong); err != nil || resp.CheckError != "" || len(store.saved) != 1 || len(tried) != before {
		t.Fatalf("save anyway: %+v %v", resp, err)
	}
	// The password never follows a source to another host or scheme: such a
	// move is refused before any request is tried.
	before = len(tried)
	for _, url := range []string{"https://elsewhere.example.com", "http://charts.example.com"} {
		moved := &sescoutv1.SaveHubHelmSourceRequest{PreviousName: "private", Name: "private", Kind: "http", Url: url, Username: "u"}
		if _, err := svc.CheckHubHelmSource(hubAdminCtx(), moved); status.Code(err) != codes.InvalidArgument || len(tried) != before {
			t.Fatalf("moved to %s: %v (%d tries)", url, err, len(tried)-before)
		}
	}
}

func TestHubHelmSourcesArtifactHub(t *testing.T) {
	store := &fakeHelmSources{listing: helmsources.Listing{Loaded: true}}
	svc := NewHubHelmSourcesService(oidcconfig.ForAdminGroups("admins"), store, nil, nil, newTestLogger(t))
	resp, err := svc.SetHubArtifactHub(hubAdminCtx(), &sescoutv1.SetHubArtifactHubRequest{Enabled: true})
	if err != nil || !resp.GetSources().GetArtifactHub() || resp.GetSources().GetArtifactHubByValues() {
		t.Fatalf("on: %+v %v", resp, err)
	}
	store.err = errors.New("connection refused")
	if _, err := svc.SetHubArtifactHub(hubAdminCtx(), &sescoutv1.SetHubArtifactHubRequest{}); status.Code(err) != codes.Unavailable {
		t.Fatalf("a failed write: %v", err)
	}

	byValues := &fakeHelmSources{}
	locked := NewHubHelmSourcesService(oidcconfig.ForAdminGroups("admins"), byValues, nil, nil, nil).WithArtifactHubByValues(true)
	if _, err := locked.SetHubArtifactHub(hubAdminCtx(), &sescoutv1.SetHubArtifactHubRequest{}); status.Code(err) != codes.FailedPrecondition || len(byValues.hubSet) != 0 {
		t.Fatalf("the values' switch wins: %v", err)
	}
	if list, err := locked.ListHubHelmSources(hubAdminCtx(), &sescoutv1.ListHubHelmSourcesRequest{}); err != nil || !list.ArtifactHubByValues {
		t.Fatalf("listed: %+v %v", list, err)
	}
	if _, err := NewHubHelmSourcesService(oidcconfig.ForAdminGroups("admins"), nil, nil, nil, nil).
		SetHubArtifactHub(hubAdminCtx(), &sescoutv1.SetHubArtifactHubRequest{}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("no list: %v", err)
	}
}

func TestHubHelmSourcesRefusals(t *testing.T) {
	user := identity.ContextWithIdentity(context.Background(), "user@example.com", []string{"dev"})
	for name, tc := range map[string]struct {
		cfg *oidcconfig.Config
		ctx context.Context
	}{
		"non-admin":   {oidcconfig.ForAdminGroups("admins"), user},
		"no identity": {oidcconfig.ForAdminGroups("admins"), context.Background()},
		"no guard":    {nil, hubAdminCtx()},
	} {
		store := &fakeHelmSources{}
		svc := NewHubHelmSourcesService(tc.cfg, store, valuesSources, nil, nil)
		_, listErr := svc.ListHubHelmSources(tc.ctx, &sescoutv1.ListHubHelmSourcesRequest{})
		_, saveErr := svc.SaveHubHelmSource(tc.ctx, &sescoutv1.SaveHubHelmSourceRequest{Name: "a", Kind: "http", Url: "https://a.example.com"})
		_, checkErr := svc.CheckHubHelmSource(tc.ctx, &sescoutv1.SaveHubHelmSourceRequest{Name: "a", Kind: "http", Url: "https://a.example.com"})
		_, removeErr := svc.RemoveHubHelmSource(tc.ctx, &sescoutv1.RemoveHubHelmSourceRequest{Name: "a"})
		_, hubErr := svc.SetHubArtifactHub(tc.ctx, &sescoutv1.SetHubArtifactHubRequest{Enabled: true})
		for _, err := range []error{listErr, saveErr, checkErr, removeErr, hubErr} {
			if status.Code(err) != codes.PermissionDenied {
				t.Errorf("%s: %v", name, err)
			}
		}
		if len(store.saved)+len(store.removed)+len(store.hubSet) != 0 {
			t.Errorf("%s: the store was touched", name)
		}
	}

	svc := NewHubHelmSourcesService(oidcconfig.ForAdminGroups("admins"), nil, valuesSources, nil, nil)
	if _, err := svc.SaveHubHelmSource(hubAdminCtx(), &sescoutv1.SaveHubHelmSourceRequest{Name: "a"}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("no list: %v", err)
	}
	if resp, err := svc.ListHubHelmSources(hubAdminCtx(), &sescoutv1.ListHubHelmSourcesRequest{}); err != nil || len(resp.Configured) != 1 {
		t.Fatalf("no list still shows the values: %+v %v", resp, err)
	}
}
