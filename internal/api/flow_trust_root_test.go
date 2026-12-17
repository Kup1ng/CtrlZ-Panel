package api

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
	"time"
)

// What a downloaded Apple profile embeds is recorded on the Endpoint (endpoints.apple_profile_root, D106), and apple_profile_stale compares it with
// the root the zone needs now (P3 7.3). These tests run the whole path, certificate rows to the flag, with the production trust, on the rig of
// flow_trust_test.go. The fingerprints are computed here with crypto/sha256 and not with the function of the store, so a wrong function cannot
// agree with itself.

// fingerprint is the value apple_profile_root holds for a profile that embeds ca.
func fingerprint(ca trustCA) string {
	sum := sha256.Sum256(ca.der)
	return hex.EncodeToString(sum[:])
}

// record reads the Endpoint's apple_profile_root as text, "<null>" for NULL, as the owner of the database sees it.
func (r *trustRig) record(t *testing.T) string {
	t.Helper()
	var s string
	r.f.env.Scan(t, `SELECT COALESCE(apple_profile_root, '<null>') FROM ctrlz.endpoints WHERE id = $1`, []any{r.ep.ID}, &s)
	return s
}

// generatedAt reads apple_profile_generated_at as text, "<null>" for NULL.
func (r *trustRig) generatedAt(t *testing.T) string {
	t.Helper()
	var s string
	r.f.env.Scan(t, `SELECT COALESCE(apple_profile_generated_at::text, '<null>') FROM ctrlz.endpoints WHERE id = $1`, []any{r.ep.ID}, &s)
	return s
}

// profileNewerThanRoot says whether the profile is newer than the active zone CA row, so the clause of T-248 ("the root is newer than the
// profile") cannot be what marks it. A test that wants the record clause alone asserts it.
func (r *trustRig) profileNewerThanRoot(t *testing.T) bool {
	t.Helper()
	var newer bool
	r.f.env.Scan(t, `SELECT e.apple_profile_generated_at >= (SELECT max(z.created_at) FROM ctrlz.certificates z WHERE z.kind = 'zone_ca' AND z.state = 'active')
		FROM ctrlz.endpoints e WHERE e.id = $1`, []any{r.ep.ID}, &newer)
	return newer
}

func (r *trustRig) stale(t *testing.T) bool {
	t.Helper()
	var e struct {
		Stale bool `json:"apple_profile_stale"`
	}
	r.a.get("/endpoints/"+r.ep.ID.String()).want(200, "").json(&e)
	return e.Stale
}

// publicWildcard inserts an active wildcard that covers the zone and chains to the rig's public root.
func (r *trustRig) publicWildcard(t *testing.T) {
	t.Helper()
	now := r.f.ck.now()
	chain := r.root.leaf(t, linkZone, now.Add(-time.Hour), now.Add(30*24*time.Hour))
	r.wildcard(t, chain, []string{linkZone, "*." + linkZone, "*.verify." + linkZone}, now.Add(-time.Hour), now.Add(30*24*time.Hour))
}

// PT-r1-7: a profile made while a public wildcard covered the zone embeds no root. When the wildcard ends and no reissue follows, the nodes serve
// the private-CA leaf again and the device fails every lookup. The zone CA row predates the profile, so the root-newer clause says nothing; the
// record is what marks it.
func TestAppleProfileMadeUnderWildcardIsStaleWhenTheWildcardEnds(t *testing.T) {
	r := newTrustRig(t)
	now := r.f.ck.now()
	ca1 := newTrustCA(t, "zone CA 1", now.Add(-time.Hour), now.Add(3650*24*time.Hour))
	r.zoneCA(t, ca1, now.Add(-30*time.Minute)) // exists long before the profile, as the hub issues it whether or not a wildcard covers the zone
	r.publicWildcard(t)

	if got := r.record(t); got != "<null>" {
		t.Fatalf("an Endpoint that never downloaded has the record %q", got)
	}
	r.fetch(t).want(200, "")
	if got := r.record(t); got != "" {
		t.Fatalf("a profile made under a public wildcard records %q, want the empty string (no root)", got)
	}
	if !r.profileNewerThanRoot(t) {
		t.Fatal("the test is wrong: the zone CA row must be older than the profile, or the old clause would answer")
	}
	if r.stale(t) {
		t.Error("a profile with no root is stale while the wildcard still covers the zone")
	}

	r.retireWildcards(t) // the wildcard ends, nothing is reissued
	if !r.stale(t) {
		t.Error("a profile with no root is not stale once the wildcard ended and the zone is private again (PT-r1-7)")
	}
	var page struct {
		Items []struct {
			ID    string `json:"id"`
			Stale bool   `json:"apple_profile_stale"`
		} `json:"items"`
	}
	r.a.get("/endpoints").want(200, "").json(&page)
	seen := false
	for _, it := range page.Items {
		if it.ID == r.ep.ID.String() {
			seen = true
			if !it.Stale {
				t.Error("the list does not mark the profile the single read marks")
			}
		} else if it.Stale {
			t.Errorf("the list marks %s, which never downloaded a profile", it.ID)
		}
	}
	if !seen {
		t.Fatal("the list has no row for the Endpoint")
	}

	// The person downloads again: the profile now embeds the zone CA, records its fingerprint, and is not stale.
	r.fetch(t).want(200, "")
	if got := r.record(t); got != fingerprint(ca1) {
		t.Errorf("a profile that embeds the zone CA records %q, want its fingerprint %q", got, fingerprint(ca1))
	}
	if r.stale(t) {
		t.Error("a profile that holds the current root is stale")
	}

	// A wildcard that covers the zone again makes the root unnecessary: a profile that holds one is not stale for it.
	r.publicWildcard(t)
	if r.stale(t) {
		t.Error("a profile with a root is stale while a public wildcard covers the zone")
	}
}

// A profile that holds a root the zone has replaced is stale, by the record alone: the new row is backdated here to before the profile, so the
// clause of T-248 cannot be what answers. A profile that holds the replacing root is not stale.
func TestAppleProfileHoldingAReplacedRootIsStale(t *testing.T) {
	r := newTrustRig(t)
	now := r.f.ck.now()
	ca1 := newTrustCA(t, "zone CA 1", now.Add(-time.Hour), now.Add(3650*24*time.Hour))
	r.zoneCA(t, ca1, now.Add(-30*time.Minute))
	r.fetch(t).want(200, "")
	if got := r.record(t); got != fingerprint(ca1) {
		t.Fatalf("record %q, want the fingerprint of ca1 %q", got, fingerprint(ca1))
	}
	if r.stale(t) {
		t.Fatal("a profile that holds the current root is stale")
	}

	ca2 := newTrustCA(t, "zone CA 2", now.Add(-time.Hour), now.Add(3650*24*time.Hour))
	r.zoneCA(t, ca2, now.Add(-20*time.Minute)) // older than the profile on purpose
	if !r.profileNewerThanRoot(t) {
		t.Fatal("the test is wrong: the replacing row must be older than the profile")
	}
	if !r.stale(t) {
		t.Error("a profile that holds a root the zone has replaced is not stale")
	}

	r.fetch(t).want(200, "")
	if got := r.record(t); got != fingerprint(ca2) {
		t.Errorf("record %q, want the fingerprint of ca2 %q", got, fingerprint(ca2))
	}
	if r.stale(t) {
		t.Error("a profile made after the replacement is stale")
	}

	// And a reissue after the download marks it, as it always did (the two clauses agree).
	ca3 := newTrustCA(t, "zone CA 3", now.Add(-time.Hour), now.Add(3650*24*time.Hour))
	r.zoneCA(t, ca3, r.f.ck.now().Add(time.Hour))
	if !r.stale(t) {
		t.Error("a reissue after the download does not mark the profile")
	}
}

// A profile made before migration 0135 has a NULL record and is judged as before: no reason is added for it, and the root-newer clause still
// marks it.
func TestAppleProfileWithNoRecordIsJudgedAsBefore(t *testing.T) {
	r := newTrustRig(t)
	f := r.f
	now := f.ck.now()
	ca1 := newTrustCA(t, "zone CA 1", now.Add(-time.Hour), now.Add(3650*24*time.Hour))
	r.zoneCA(t, ca1, now.Add(-30*time.Minute))
	r.publicWildcard(t)
	r.fetch(t).want(200, "")
	f.env.Exec(t, `UPDATE ctrlz.endpoints SET apple_profile_root = NULL WHERE id = $1`, r.ep.ID) // what a profile of before the migration looks like
	r.retireWildcards(t)
	if r.record(t) != "<null>" || !r.profileNewerThanRoot(t) {
		t.Fatal("the test is wrong: the record must be NULL and the root older than the profile")
	}
	if r.stale(t) {
		t.Error("a NULL record added a reason: a pre-migration profile of a private zone, older root, is stale")
	}

	// The other reasons stay, whatever the record says: a resolver id that differs from the profile's marks it.
	f.env.Exec(t, `UPDATE ctrlz.endpoints SET apple_profile_resolver_id = $2 WHERE id = $1`, r.ep.ID, strings.Repeat("a", 26))
	if !r.stale(t) {
		t.Error("a resolver id that differs from the profile's does not mark it")
	}
	f.env.Exec(t, `UPDATE ctrlz.endpoints SET apple_profile_resolver_id = resolver_id WHERE id = $1`, r.ep.ID)
	if r.stale(t) {
		t.Fatal("the test is wrong: the profile must be unmarked again before the reissue")
	}

	// A reissue after it marks it by the old clause.
	ca2 := newTrustCA(t, "zone CA 2", now.Add(-time.Hour), now.Add(3650*24*time.Hour))
	r.zoneCA(t, ca2, f.ck.now().Add(time.Hour))
	if !r.stale(t) {
		t.Error("a NULL record stopped the root-newer clause from marking a reissue")
	}
}

// The record is written with the other three columns by the download and by nothing else; a download that is refused leaves all four as they
// were.
func TestAppleProfileRootIsWrittenWithTheDownloadOnly(t *testing.T) {
	r := newTrustRig(t)
	f := r.f
	now := f.ck.now()
	ca1 := newTrustCA(t, "zone CA 1", now.Add(-time.Hour), now.Add(3650*24*time.Hour))
	r.zoneCA(t, ca1, now.Add(-30*time.Minute))
	r.publicWildcard(t)

	// Creating the link, reading the Endpoint and the list write nothing.
	var link pLinkURL
	r.apple(map[string]any{"protocol": "doh"}).want(201, "").json(&link)
	r.a.get("/endpoints/"+r.ep.ID.String()).want(200, "")
	r.a.get("/endpoints").want(200, "")
	if r.record(t) != "<null>" || r.generatedAt(t) != "<null>" {
		t.Fatalf("something wrote the Apple columns before a download: %q %q", r.record(t), r.generatedAt(t))
	}

	f.ck.add(2 * time.Second)
	r.download(valueOf(t, link.URL)).want(200, "")
	var all struct{ Gen, Pair, Res, Root bool }
	f.env.Scan(t, `SELECT apple_profile_generated_at IS NOT NULL, apple_profile_pair_version IS NOT NULL, apple_profile_resolver_id IS NOT NULL,
		apple_profile_root IS NOT NULL FROM ctrlz.endpoints WHERE id = $1`, []any{r.ep.ID}, &all.Gen, &all.Pair, &all.Res, &all.Root)
	if !all.Gen || !all.Pair || !all.Res || !all.Root {
		t.Fatalf("a download did not write all four columns: %+v", all)
	}
	genBefore, rootBefore := r.generatedAt(t), r.record(t)

	// The zone turns private with a CA row that is no root: the builder is off, the download is refused, nothing is written.
	r.retireWildcards(t)
	r.zoneCAText(t, "x", f.ck.now())
	r.fetch(t).want(409, "setup_unavailable")
	if g, c := r.generatedAt(t), r.record(t); g != genBefore || c != rootBefore {
		t.Errorf("a refused download changed the record: generated_at %q -> %q, root %q -> %q", genBefore, g, rootBefore, c)
	}
	// With a good row again the download works and the record follows the file that was made.
	r.zoneCA(t, ca1, f.ck.now())
	r.fetch(t).want(200, "")
	if got := r.record(t); got != fingerprint(ca1) {
		t.Errorf("record %q after the new download, want %q", got, fingerprint(ca1))
	}
}

// Two tenants: A's record is A's. B's download writes B's row alone, B's Endpoint is judged by B's own record, and the API shows no record to
// anyone.
func TestAppleProfileRootTwoTenants(t *testing.T) {
	r := newTrustRig(t)
	f := r.f
	now := f.ck.now()
	ca := newTrustCA(t, "zone CA", now.Add(-time.Hour), now.Add(3650*24*time.Hour))
	r.zoneCA(t, ca, now.Add(-30*time.Minute))
	r.publicWildcard(t)

	b := f.makeSession(f.env.B.Tenant, f.env.B.User)
	var created struct {
		Endpoints []pEndpoint `json:"endpoints"`
	}
	b.do("POST", "/endpoints", map[string]any{"type": f.endpointType(), "names": []string{"other tenant"}, "profile_id": f.env.B.Profile.String()},
		idem("trust-root-ep-b")).want(201, "").json(&created)
	epB := created.Endpoints[0]
	staleOf := func(s *client, id string) bool {
		t.Helper()
		var e struct {
			Stale bool `json:"apple_profile_stale"`
		}
		s.get("/endpoints/"+id).want(200, "").json(&e)
		return e.Stale
	}
	recordOf := func(id any) string {
		t.Helper()
		var s string
		f.env.Scan(t, `SELECT COALESCE(apple_profile_root, '<null>') FROM ctrlz.endpoints WHERE id = $1`, []any{id}, &s)
		return s
	}

	r.fetch(t).want(200, "") // A's profile under the wildcard: no root
	r.retireWildcards(t)     // the zone is private now
	if !staleOf(r.a, r.ep.ID.String()) {
		t.Fatal("A's profile without a root is not stale in a private zone")
	}
	if staleOf(b, epB.ID.String()) {
		t.Error("A's record marked B's Endpoint, which never downloaded")
	}

	// B downloads in private mode: its record is the root's fingerprint, A's is untouched.
	var linkB pLinkURL
	b.post("/endpoints/"+epB.ID.String()+"/apple-profile", map[string]any{"protocol": "doh"}).want(201, "").json(&linkB)
	f.ck.add(2 * time.Second)
	f.client().get("/public/apple-profile/"+valueOf(t, linkB.URL)).want(200, "")
	if got := recordOf(epB.ID); got != fingerprint(ca) {
		t.Errorf("B's record %q, want %q", got, fingerprint(ca))
	}
	if got := recordOf(r.ep.ID); got != "" {
		t.Errorf("B's download changed A's record to %q", got)
	}
	if staleOf(b, epB.ID.String()) {
		t.Error("B's profile that holds the current root is stale")
	}
	if !staleOf(r.a, r.ep.ID.String()) {
		t.Error("B's download cleared A's stale mark")
	}

	// The record is no part of any answer, and A reads nothing of B's Endpoint.
	for _, body := range [][]byte{r.a.get("/endpoints/"+r.ep.ID.String()).want(200, "").Body, r.a.get("/endpoints").want(200, "").Body} {
		if strings.Contains(string(body), "apple_profile_root") || strings.Contains(string(body), fingerprint(ca)) {
			t.Error("an Endpoint answer carries the Apple profile root")
		}
	}
	r.a.get("/endpoints/"+epB.ID.String()).want(404, "not_found")
}
