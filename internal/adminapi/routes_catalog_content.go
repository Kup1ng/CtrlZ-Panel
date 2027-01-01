package adminapi

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/netip"
	"sort"
	"strings"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/adminapi/gen"
	"github.com/Kup1ng/CtrlZ-Panel/internal/auth/audit"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/check"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/logos"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
	"github.com/Kup1ng/CtrlZ-Panel/internal/geoip"
	"github.com/Kup1ng/CtrlZ-Panel/internal/httpx"
	"github.com/Kup1ng/CtrlZ-Panel/internal/iso3166"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// The service, list, override, coverage and GeoIP routes of p6-catalog 15.1. An admin never writes a content table: every edit here is a row of
// catalog_overrides that the next build replays over the base and the imports, so the answer to a write is the effective view (the table with the
// overrides applied), and the lists on the page show what the last build made.
//
// The value of an override row is JSON, written here and read by the build (S2). For target `service`: op `add` holds the whole service
// {category, name_en, name_fa, name_fa_reviewed, iranian, risk, allowed_regions, logo}, op `set` any subset of those and `state`. For
// `service_domain`: key `<slug>/<pattern>`, op `add` holds {kind}, op `remove` none. For `no_redirect` op `add` holds {scope}. The other targets
// hold no value.

// svcValue is the value of a `service` override.
type svcValue struct {
	Category       *string   `json:"category,omitempty"`
	NameEN         *string   `json:"name_en,omitempty"`
	NameFA         *string   `json:"name_fa,omitempty"`
	NameFAReviewed *bool     `json:"name_fa_reviewed,omitempty"`
	Iranian        *bool     `json:"iranian,omitempty"`
	Risk           *bool     `json:"risk,omitempty"`
	AllowedRegions *[]string `json:"allowed_regions,omitempty"`
	Logo           *string   `json:"logo,omitempty"`
	State          *string   `json:"state,omitempty"`
}

// merge puts the fields n sets over v.
func (v svcValue) merge(n svcValue) svcValue {
	if n.Category != nil {
		v.Category = n.Category
	}
	if n.NameEN != nil {
		v.NameEN = n.NameEN
	}
	if n.NameFA != nil {
		v.NameFA = n.NameFA
	}
	if n.NameFAReviewed != nil {
		v.NameFAReviewed = n.NameFAReviewed
	}
	if n.Iranian != nil {
		v.Iranian = n.Iranian
	}
	if n.Risk != nil {
		v.Risk = n.Risk
	}
	if n.AllowedRegions != nil {
		v.AllowedRegions = n.AllowedRegions
	}
	if n.Logo != nil {
		v.Logo = n.Logo
	}
	if n.State != nil {
		v.State = n.State
	}
	return v
}

func (s *Server) logoKnown(slug string) bool {
	if s.d.LogoKnown != nil {
		return s.d.LogoKnown(slug)
	}
	return logos.Known(slug)
}

func errUnprocessable(code string, fields ...httpx.FieldError) *httpx.Error {
	e := httpx.New(422, code)
	if len(fields) > 0 {
		e = e.WithFields(fields...)
	}
	return e
}

func serviceFlags(dead, again, unreviewed bool, domains int) []gen.CatalogServiceFlag {
	out := []gen.CatalogServiceFlag{}
	if dead {
		out = append(out, "dead")
	}
	if again {
		out = append(out, "registered_again")
	}
	if unreviewed {
		out = append(out, "name_unreviewed")
	}
	if domains == 1 {
		out = append(out, "one_domain")
	}
	return out
}

func pageCursor(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }

func fromCursor(c *string) (string, bool) {
	if c == nil || *c == "" {
		return "", true
	}
	b, err := base64.RawURLEncoding.DecodeString(*c)
	return string(b), err == nil && len(b) <= 512
}

func pageSize(p *gen.Limit) int {
	n := 50
	if p != nil {
		n = int(*p)
	}
	return max(1, min(n, 100))
}

// ---- services ---------------------------------------------------------------------------------------------------------------------------

// ListCatalogServiceRows is GET /catalog/services: the services of the last build, by slug.
func (s *Server) ListCatalogServiceRows(ctx context.Context, req gen.ListCatalogServiceRowsRequestObject) (gen.ListCatalogServiceRowsResponseObject, error) {
	after, ok := fromCursor(req.Params.Cursor)
	if !ok {
		return nil, errValidation("cursor", "invalid")
	}
	state := ""
	if req.Params.State != nil {
		state = string(*req.Params.State)
	}
	q, category := "", ""
	if req.Params.Q != nil {
		q = *req.Params.Q
	}
	if req.Params.Category != nil {
		category = *req.Params.Category
	}
	flag := ""
	if req.Params.Flag != nil {
		flag = string(*req.Params.Flag)
	}
	limit := pageSize(req.Params.Limit)
	out := gen.CatalogServicePage{Items: []gen.CatalogServiceRow{}, Categories: []gen.CatalogServiceCategory{}}
	err := s.catalogRead(ctx, func(g catalogTx) error {
		cats, err := g.CatalogCategoriesAll()
		if err != nil {
			return err
		}
		for _, c := range cats {
			out.Categories = append(out.Categories, gen.CatalogServiceCategory{Id: c.ID, NameFa: c.NameFA, NameEn: c.NameEN})
		}
		rows, err := g.CatalogAdminServices(q, category, state, flag, after, limit+1)
		if err != nil {
			return err
		}
		if len(rows) > limit {
			c := pageCursor(rows[limit-1].Slug)
			out.NextCursor = &c
			rows = rows[:limit]
		}
		for _, r := range rows {
			row := gen.CatalogServiceRow{
				Slug: gen.CatalogSlug(r.Slug), CategoryId: r.Category, NameEn: r.NameEN, NameFa: r.NameFA, State: gen.CatalogServiceRowState(r.State),
				Iranian: r.Iranian, Origin: gen.CatalogServiceRowOrigin(r.Origin), DomainCount: r.Domains,
				Flags: serviceFlags(r.Dead, r.ReregisteredAgain, !r.NameFAReviewed, r.Domains),
			}
			if r.Logo != "" {
				l := r.Logo
				row.Logo = &l
			}
			out.Items = append(out.Items, row)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return gen.ListCatalogServiceRows200JSONResponse(out), nil
}

// singleReviewed says whether the one-domain service has been reviewed (8.4). The flag lives in the base, which the admin cannot read, so the
// answer comes from the S7 line of the current version's report: when the line passed, every one-domain service is reviewed; when it failed, the
// services in its samples are not, and when it failed with more violations than samples the rest are not known and count as not reviewed.
func singleReviewed(rep reportDoc, slug string, samples map[string]bool) bool {
	for _, l := range rep.Lines {
		if strings.EqualFold(l.ID, "S7") {
			if l.Total == 0 {
				return true
			}
			return !samples[slug] && len(samples) >= l.Total
		}
	}
	return false
}

// s7Samples is the set of slugs that the S7 line of a report names.
func s7Samples(raw []byte) map[string]bool {
	var doc struct {
		Lines []struct {
			ID      string
			Samples []string
		} `json:"lines"`
	}
	_ = json.Unmarshal(raw, &doc)
	out := map[string]bool{}
	for _, l := range doc.Lines {
		if strings.EqualFold(l.ID, "S7") {
			for _, x := range l.Samples {
				slug, _, _ := strings.Cut(x, ":")
				out[slug] = true
			}
		}
	}
	return out
}

// currentReport reads the report of the current version (an empty one when nothing is released).
func currentReport(g catalogTx) (store.CatalogVersion, reportDoc, bool, error) {
	v, ok, err := g.CatalogVersionInState("current")
	if err != nil || !ok {
		return store.CatalogVersion{}, reportDoc{}, false, err
	}
	return v, decodeReport(v.Report), true, nil
}

func overrideRowOf(o store.CatalogOverride) gen.CatalogOverrideRow {
	r := gen.CatalogOverrideRow{Id: o.ID, Target: gen.CatalogOverrideRowTarget(o.Target), Key: o.Key, Op: gen.CatalogOverrideRowOp(o.Op), CreatedAt: o.CreatedAt.UTC()}
	if o.Note != nil {
		r.Note = *o.Note
	}
	return r
}

// serviceDetail is the effective view of one service: the row of the last build with the overrides applied, or, for a service the admin added
// and the build has not made yet, the override alone. found is false when the slug is in neither.
func serviceDetail(g catalogTx, slug string) (gen.CatalogServiceDetail, bool, error) {
	tbl, inTable, err := g.CatalogAdminServiceGet(slug)
	if err != nil {
		return gen.CatalogServiceDetail{}, false, err
	}
	ovs, err := g.CatalogOverrides()
	if err != nil {
		return gen.CatalogServiceDetail{}, false, err
	}
	var val svcValue
	pending := false
	prefix := slug + "/"
	domOv := map[string]store.CatalogOverride{}
	for _, o := range ovs {
		switch {
		case o.Target == "service" && o.Key == slug:
			var v svcValue
			if len(o.Value) > 0 {
				_ = json.Unmarshal(o.Value, &v)
			}
			val = val.merge(v)
			pending = o.Op == "add"
		case o.Target == "service_domain" && strings.HasPrefix(o.Key, prefix):
			domOv[strings.TrimPrefix(o.Key, prefix)] = o
		}
	}
	if !inTable && !pending {
		return gen.CatalogServiceDetail{}, false, nil
	}
	d := gen.CatalogServiceDetail{Slug: gen.CatalogSlug(slug), Domains: []gen.CatalogServiceDomain{}, Flags: []gen.CatalogServiceFlag{}, State: "available", Origin: "admin"}
	dead, again := false, false
	if inTable {
		d.CategoryId, d.NameEn, d.NameFa, d.State, d.Origin = tbl.Category, tbl.NameEN, tbl.NameFA, gen.CatalogServiceDetailState(tbl.State), gen.CatalogServiceDetailOrigin(tbl.Origin)
		d.Iranian, d.NameFaReviewed, d.Risk, d.WireId = tbl.Iranian, tbl.NameFAReviewed, tbl.Risk, int64(tbl.WireID)
		if tbl.Logo != "" {
			l := tbl.Logo
			d.Logo = &l
		}
		if tbl.AllowedRegions != nil {
			r := tbl.AllowedRegions
			d.AllowedRegions = &r
		}
		doms, err := g.CatalogAdminDomains(slug)
		if err != nil {
			return d, false, err
		}
		for _, x := range doms {
			if o, ok := domOv[x.Pattern]; ok && o.Op == "remove" {
				continue
			}
			d.Domains = append(d.Domains, gen.CatalogServiceDomain{Pattern: gen.CatalogPattern(x.Pattern), Kind: gen.CatalogDomainKind(x.Kind), Origin: gen.CatalogOrigin(x.Origin),
				Check: gen.CatalogServiceDomainCheck(x.Check), CheckedAt: timePtr(x.CheckedAt), DeadSince: timePtr(x.DeadSince), ReregisteredAt: timePtr(x.ReregisteredAt)})
			dead = dead || x.Check == "dead"
			again = again || x.ReregisteredAt != nil
			delete(domOv, x.Pattern)
		}
	}
	if val.Category != nil {
		d.CategoryId = *val.Category
	}
	if val.NameEN != nil {
		d.NameEn = *val.NameEN
	}
	if val.NameFA != nil {
		d.NameFa = *val.NameFA
	}
	if val.NameFAReviewed != nil {
		d.NameFaReviewed = *val.NameFAReviewed
	}
	if val.Iranian != nil {
		d.Iranian = *val.Iranian
	}
	if val.Risk != nil {
		d.Risk = *val.Risk
	}
	if val.AllowedRegions != nil {
		r := *val.AllowedRegions
		d.AllowedRegions = &r
	}
	if val.Logo != nil {
		l := *val.Logo
		d.Logo = &l
	}
	if val.State != nil {
		d.State = gen.CatalogServiceDetailState(*val.State)
	}
	// Domains the admin added that the build has not made yet, in pattern order.
	var adds []string
	for p, o := range domOv {
		if o.Op == "add" {
			adds = append(adds, p)
		}
	}
	sort.Strings(adds)
	for _, p := range adds {
		var v struct {
			Kind string `json:"kind"`
		}
		_ = json.Unmarshal(domOv[p].Value, &v)
		if v.Kind == "" {
			v.Kind = "domain"
		}
		d.Domains = append(d.Domains, gen.CatalogServiceDomain{Pattern: gen.CatalogPattern(p), Kind: gen.CatalogDomainKind(v.Kind), Origin: "admin", Check: "unknown"})
	}
	d.Flags = serviceFlags(dead, again, !d.NameFaReviewed, len(d.Domains))
	if len(d.Domains) == 1 {
		v, rep, _, err := currentReport(g)
		if err != nil {
			return d, false, err
		}
		d.SingleReviewed = singleReviewed(rep, slug, s7Samples(v.Report))
	}
	return d, true, nil
}

// GetCatalogServiceRow is GET /catalog/services/{slug}.
func (s *Server) GetCatalogServiceRow(ctx context.Context, req gen.GetCatalogServiceRowRequestObject) (gen.GetCatalogServiceRowResponseObject, error) {
	var out gen.CatalogServiceDetail
	err := s.catalogRead(ctx, func(g catalogTx) error {
		d, ok, err := serviceDetail(g, string(req.Slug))
		out = d
		return orNotFound(err, ok)
	})
	if err != nil {
		return nil, err
	}
	return gen.GetCatalogServiceRow200JSONResponse(out), nil
}

// putOverride writes one override row for target and key, as the matrix of a change of mind needs (an admin has no UPDATE, only INSERT and DELETE):
//   - no row yet: insert it;
//   - a row with the same op: nothing to do;
//   - a row with the opposite op (an add and a remove): the new request undoes the old one, so the old row is deleted and nothing is inserted.
//
// A `service` override is merged by the caller (delete and insert with the merged value), so it does not go through here.
func (s *Server) putOverride(g catalogTx, admin uuid.UUID, target audit.CatalogOverrideTarget, key string, op audit.CatalogOverrideOp, value any, note *string) error {
	old, found, err := g.CatalogOverrideGet(string(target), key)
	if err != nil {
		return err
	}
	if found {
		if old.Op == string(op) {
			return nil
		}
		return s.dropOverride(g, admin, old)
	}
	var raw []byte
	if value != nil {
		if raw, err = json.Marshal(value); err != nil {
			return httpx.Internal()
		}
	}
	return s.insertOverride(g, admin, target, key, op, raw, note)
}

func (s *Server) insertOverride(g catalogTx, admin uuid.UUID, target audit.CatalogOverrideTarget, key string, op audit.CatalogOverrideOp, raw []byte, note *string) error {
	id, created, err := g.CatalogOverrideAdd(string(target), key, string(op), raw, note, admin)
	if err != nil {
		return err
	}
	if !created {
		// Another admin wrote the same target and key between the read and the insert. No request is open here, so the answer says what
		// happened: the slug is taken, or the row changed under the edit.
		if target == audit.CatalogTargetService {
			return errConflict(httpx.CodeSlugTaken)
		}
		return errConflict(httpx.CodeConflict)
	}
	_, err = audit.Admin(g, s.now(), admin, httpx.ClientIPFrom(g.Context()), audit.CatalogOverrideAdd{Override: id, Kind: target, Op: op})
	return err
}

func (s *Server) dropOverride(g catalogTx, admin uuid.UUID, o store.CatalogOverride) error {
	ok, err := g.CatalogOverrideDelete(o.ID)
	if err := orNotFound(err, ok); err != nil {
		return err
	}
	t, _ := audit.ParseCatalogOverrideTarget(o.Target)
	op, _ := audit.ParseCatalogOverrideOp(o.Op)
	_, err = audit.Admin(g, s.now(), admin, httpx.ClientIPFrom(g.Context()), audit.CatalogOverrideDelete{Override: o.ID, Kind: t, Op: op})
	return err
}

// domainRefusal judges one pattern an admin gives a service (8.2, 15.1): the reason is the code of the field it answers on. It returns the
// canonical pattern.
func (s *Server) domainRefusal(g catalogTx, slug, raw string) (string, *httpx.Error, error) {
	refuse := func(reason string) *httpx.Error {
		return errUnprocessable(httpx.CodeDomainRefused, httpx.FieldError{Name: "domains", Code: reason})
	}
	p, ok := check.Canonical(raw)
	if !ok || check.LabelCount(p) < 2 {
		return "", refuse("invalid"), nil
	}
	if check.IsPublicSuffix(p) {
		return "", refuse("public_suffix"), nil
	}
	if denied, err := g.CatalogDenylistCovers(p); err != nil || denied {
		if err != nil {
			return "", nil, err
		}
		return "", refuse("denylist"), nil
	}
	owners, err := g.CatalogDomainOwners(p)
	if err != nil {
		return "", nil, err
	}
	for _, o := range owners {
		if o != slug {
			return "", refuse("other_service"), nil
		}
	}
	return p, nil, nil
}

// iranianName says a pattern is Iranian (under .ir or .ایران, or on the never-proxied list), which a service that is not Iranian may not hold.
func iranianName(g catalogTx, p string) (bool, error) {
	if check.UnderIR(p) {
		return true, nil
	}
	return g.CatalogNoRedirectCovers(p)
}

// CreateCatalogService is POST /catalog/services.
func (s *Server) CreateCatalogService(ctx context.Context, req gen.CreateCatalogServiceRequestObject) (gen.CreateCatalogServiceResponseObject, error) {
	if req.Body == nil {
		return nil, httpx.BadRequest()
	}
	b := req.Body
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	if b.Logo != nil && !s.logoKnown(*b.Logo) {
		return nil, errUnprocessable(httpx.CodeLogoUnknown)
	}
	if b.AllowedRegions != nil {
		for _, c := range *b.AllowedRegions {
			if !iso3166.Valid(c) {
				return nil, errValidation("allowed_regions", "invalid")
			}
		}
	}
	slug := string(b.Slug)
	var out gen.CatalogServiceDetail
	err = s.catalogWrite(ctx, func(g catalogTx) error {
		if _, taken, err := g.CatalogAdminServiceGet(slug); err != nil || taken {
			if err != nil {
				return err
			}
			return errConflict(httpx.CodeSlugTaken)
		}
		if _, pend, err := g.CatalogOverrideGet("service", slug); err != nil || pend {
			if err != nil {
				return err
			}
			return errConflict(httpx.CodeSlugTaken)
		}
		cats, err := g.CatalogCategoriesAll()
		if err != nil {
			return err
		}
		known := false
		for _, c := range cats {
			known = known || c.ID == b.Category
		}
		if !known {
			return errValidation("category", "unknown")
		}
		sz, err := g.CatalogSizes()
		if err != nil {
			return err
		}
		if sz.Services+1 > source.MaxServices || len(b.Domains) > source.MaxServiceDomains || sz.ServiceDomains+int64(len(b.Domains)) > source.MaxServiceDomainsTotal {
			return errUnprocessable(httpx.CodeDomainRefused, httpx.FieldError{Name: "domains", Code: "limit"})
		}
		type dom struct{ pattern, kind string }
		var doms []dom
		seen := map[string]bool{}
		for _, d := range b.Domains {
			pat, refusal, err := s.domainRefusal(g, slug, string(d.Pattern))
			if err != nil || refusal != nil {
				if err != nil {
					return err
				}
				return refusal
			}
			if !b.Iranian {
				if ir, err := iranianName(g, pat); err != nil || ir {
					if err != nil {
						return err
					}
					return errUnprocessable(httpx.CodeIranianName, httpx.FieldError{Name: "domains", Code: "iranian"})
				}
			}
			if !seen[pat] {
				seen[pat] = true
				doms = append(doms, dom{pat, string(d.Kind)})
			}
		}
		regions := []string{}
		if b.AllowedRegions != nil {
			regions = *b.AllowedRegions
		}
		val := svcValue{Category: &b.Category, NameEN: &b.NameEn, NameFA: &b.NameFa, NameFAReviewed: ptr(true), Iranian: &b.Iranian, Risk: &b.Risk, AllowedRegions: &regions, Logo: b.Logo}
		raw, err := json.Marshal(val)
		if err != nil {
			return httpx.Internal()
		}
		if err := s.insertOverride(g, p.AdminID, audit.CatalogTargetService, slug, audit.CatalogOpAdd, raw, nil); err != nil {
			return err
		}
		for _, d := range doms {
			dv, _ := json.Marshal(struct {
				Kind string `json:"kind"`
			}{d.kind})
			if err := s.insertOverride(g, p.AdminID, audit.CatalogTargetServiceDomain, slug+"/"+d.pattern, audit.CatalogOpAdd, dv, nil); err != nil {
				return err
			}
		}
		d, ok, err := serviceDetail(g, slug)
		out = d
		return orNotFound(err, ok)
	})
	if err != nil {
		return nil, err
	}
	return gen.CreateCatalogService201JSONResponse(out), nil
}

// PatchCatalogService is PATCH /catalog/services/{slug}. One override row holds all the edits of a service; a second edit deletes the row and
// writes it again merged, because the admin role has no UPDATE on the table (a change of mind is a delete and a new row, 3.2).
func (s *Server) PatchCatalogService(ctx context.Context, req gen.PatchCatalogServiceRequestObject) (gen.PatchCatalogServiceResponseObject, error) {
	if req.Body == nil {
		return nil, httpx.BadRequest()
	}
	b := req.Body
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	if b.Logo != nil && !s.logoKnown(*b.Logo) {
		return nil, errUnprocessable(httpx.CodeLogoUnknown)
	}
	if b.AllowedRegions != nil {
		for _, c := range *b.AllowedRegions {
			if !iso3166.Valid(c) {
				return nil, errValidation("allowed_regions", "invalid")
			}
		}
	}
	slug := string(req.Slug)
	patch := svcValue{Category: b.Category, NameEN: b.NameEn, NameFA: b.NameFa, NameFAReviewed: b.NameFaReviewed, Iranian: b.Iranian, Risk: b.Risk, AllowedRegions: b.AllowedRegions, Logo: b.Logo}
	if b.State != nil {
		st := string(*b.State)
		patch.State = &st
	}
	// A person who types a Persian name has read it (8.9), unless the request says otherwise.
	if patch.NameFA != nil && patch.NameFAReviewed == nil {
		patch.NameFAReviewed = ptr(true)
	}
	var out gen.CatalogServiceDetail
	err = s.catalogWrite(ctx, func(g catalogTx) error {
		cur, ok, err := serviceDetail(g, slug)
		if err != nil || !ok {
			return orNotFound(err, ok)
		}
		if patch.Category != nil {
			cats, err := g.CatalogCategoriesAll()
			if err != nil {
				return err
			}
			known := false
			for _, c := range cats {
				known = known || c.ID == *patch.Category
			}
			if !known {
				return errValidation("category", "unknown")
			}
		}
		// A service that stops being Iranian may not keep a domain that is (the domain would then be proxied).
		if patch.Iranian != nil && !*patch.Iranian {
			for _, d := range cur.Domains {
				if ir, err := iranianName(g, string(d.Pattern)); err != nil || ir {
					if err != nil {
						return err
					}
					return errUnprocessable(httpx.CodeIranianName, httpx.FieldError{Name: "iranian", Code: "iranian"})
				}
			}
		}
		old, found, err := g.CatalogOverrideGet("service", slug)
		if err != nil {
			return err
		}
		op := audit.CatalogOpSet
		merged := patch
		if found {
			var ov svcValue
			if len(old.Value) > 0 {
				_ = json.Unmarshal(old.Value, &ov)
			}
			merged = ov.merge(patch)
			if old.Op == "add" {
				op = audit.CatalogOpAdd
			}
			if err := s.dropOverride(g, p.AdminID, old); err != nil {
				return err
			}
		}
		raw, err := json.Marshal(merged)
		if err != nil {
			return httpx.Internal()
		}
		var note *string
		if found {
			note = old.Note
		}
		if err := s.insertOverride(g, p.AdminID, audit.CatalogTargetService, slug, op, raw, note); err != nil {
			return err
		}
		d, ok, err := serviceDetail(g, slug)
		out = d
		return orNotFound(err, ok)
	})
	if err != nil {
		return nil, err
	}
	return gen.PatchCatalogService200JSONResponse(out), nil
}

// EditCatalogServiceDomains is POST /catalog/services/{slug}/domains.
func (s *Server) EditCatalogServiceDomains(ctx context.Context, req gen.EditCatalogServiceDomainsRequestObject) (gen.EditCatalogServiceDomainsResponseObject, error) {
	if req.Body == nil {
		return nil, httpx.BadRequest()
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	slug := string(req.Slug)
	if (req.Body.Add == nil || len(*req.Body.Add) == 0) && (req.Body.Remove == nil || len(*req.Body.Remove) == 0) {
		// An edit that names no domain is a client mistake, not a no-op to audit.
		return nil, errUnprocessable(httpx.CodeValidationFailed, httpx.FieldError{Name: "add", Code: "required"})
	}
	var out gen.CatalogServiceDetail
	err = s.catalogWrite(ctx, func(g catalogTx) error {
		cur, ok, err := serviceDetail(g, slug)
		if err != nil || !ok {
			return orNotFound(err, ok)
		}
		have := map[string]bool{}
		for _, d := range cur.Domains {
			have[string(d.Pattern)] = true
		}
		sz, err := g.CatalogSizes()
		if err != nil {
			return err
		}
		adds := 0
		if req.Body.Add != nil {
			adds = len(*req.Body.Add)
		}
		if len(cur.Domains)+adds > source.MaxServiceDomains || sz.ServiceDomains+int64(adds) > source.MaxServiceDomainsTotal {
			return errUnprocessable(httpx.CodeDomainRefused, httpx.FieldError{Name: "domains", Code: "limit"})
		}
		if req.Body.Add != nil {
			for _, d := range *req.Body.Add {
				pat, refusal, err := s.domainRefusal(g, slug, string(d.Pattern))
				if err != nil || refusal != nil {
					if err != nil {
						return err
					}
					return refusal
				}
				if !cur.Iranian {
					if ir, err := iranianName(g, pat); err != nil || ir {
						if err != nil {
							return err
						}
						return errUnprocessable(httpx.CodeIranianName, httpx.FieldError{Name: "domains", Code: "iranian"})
					}
				}
				if have[pat] {
					continue
				}
				have[pat] = true
				if err := s.putOverride(g, p.AdminID, audit.CatalogTargetServiceDomain, slug+"/"+pat, audit.CatalogOpAdd, struct {
					Kind string `json:"kind"`
				}{string(d.Kind)}, nil); err != nil {
					return err
				}
			}
		}
		if req.Body.Remove != nil {
			for _, raw := range *req.Body.Remove {
				pat, ok := check.Canonical(string(raw))
				if !ok {
					return errUnprocessable(httpx.CodeDomainRefused, httpx.FieldError{Name: "domains", Code: "invalid"})
				}
				if !have[pat] {
					continue
				}
				delete(have, pat)
				if err := s.putOverride(g, p.AdminID, audit.CatalogTargetServiceDomain, slug+"/"+pat, audit.CatalogOpRemove, nil, nil); err != nil {
					return err
				}
			}
		}
		d, ok, err := serviceDetail(g, slug)
		out = d
		return orNotFound(err, ok)
	})
	if err != nil {
		return nil, err
	}
	return gen.EditCatalogServiceDomains200JSONResponse(out), nil
}

// CheckCatalogServices is POST /catalog/services:check: ask the worker to run the domain checks now (8.5).
func (s *Server) CheckCatalogServices(ctx context.Context, _ gen.CheckCatalogServicesRequestObject) (gen.CheckCatalogServicesResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	var out gen.CatalogAccepted
	err = s.catalogWrite(ctx, func(g catalogTx) (e error) {
		out.RequestId, e = s.queueRequest(g, p.AdminID, audit.CatalogCheckDomains, struct{}{}, uuid.Nil)
		return
	})
	if err != nil {
		return nil, err
	}
	return gen.CheckCatalogServices202JSONResponse(out), nil
}

// ---- lists ------------------------------------------------------------------------------------------------------------------------------

// listTarget maps the name in the path to the override target and the pattern rule of check.
func listTarget(list string) (audit.CatalogOverrideTarget, check.ListKind, bool) {
	switch list {
	case "protected":
		return audit.CatalogTargetProtected, check.ListProtected, true
	case "no-redirect":
		return audit.CatalogTargetNoRedirect, check.ListNoRedirect, true
	case "infra-denylist":
		return audit.CatalogTargetInfraDenylist, check.ListDenylist, true
	}
	return "", "", false
}

// ListCatalogListRows is GET /catalog/lists/{list}.
func (s *Server) ListCatalogListRows(ctx context.Context, req gen.ListCatalogListRowsRequestObject) (gen.ListCatalogListRowsResponseObject, error) {
	if _, _, ok := listTarget(string(req.List)); !ok {
		return nil, errNotFound()
	}
	after, ok := fromCursor(req.Params.Cursor)
	if !ok {
		return nil, errValidation("cursor", "invalid")
	}
	q, origin := "", ""
	if req.Params.Q != nil {
		q = *req.Params.Q
	}
	if req.Params.Origin != nil {
		origin = string(*req.Params.Origin)
	}
	limit := pageSize(req.Params.Limit)
	out := gen.CatalogListPage{Items: []gen.CatalogListRow{}}
	err := s.catalogRead(ctx, func(g catalogTx) error {
		rows, err := g.CatalogAdminList(string(req.List), q, origin, after, limit+1)
		if err != nil {
			return err
		}
		if len(rows) > limit {
			c := pageCursor(rows[limit-1].Pattern)
			out.NextCursor = &c
			rows = rows[:limit]
		}
		for _, r := range rows {
			row := gen.CatalogListRow{Pattern: gen.CatalogPattern(r.Pattern), Origin: gen.CatalogOrigin(r.Origin), Flags: r.Flags}
			if row.Flags == nil {
				row.Flags = []string{}
			}
			if r.Scope != "" {
				sc := gen.CatalogListRowScope(r.Scope)
				row.Scope = &sc
			}
			out.Items = append(out.Items, row)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return gen.ListCatalogListRows200JSONResponse(out), nil
}

// EditCatalogList is POST /catalog/lists/{list}. Every row is judged before any override is written, so a refused row writes nothing; the
// transaction makes the rest of the request all or nothing. An add to the never-proxied list also asks for a build (queueListBuild).
func (s *Server) EditCatalogList(ctx context.Context, req gen.EditCatalogListRequestObject) (gen.EditCatalogListResponseObject, error) {
	if req.Body == nil {
		return nil, httpx.BadRequest()
	}
	target, kind, ok := listTarget(string(req.List))
	if !ok {
		return nil, errNotFound()
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	var out gen.CatalogOverrideList
	err = s.catalogWriteAuditLast(ctx, func(g catalogTx) error {
		sz, err := g.CatalogSizes()
		if err != nil {
			return err
		}
		have, limit := sz.Protected, int64(source.MaxProtected)
		switch kind {
		case check.ListNoRedirect:
			have, limit = sz.NoRedirect, source.MaxNoRedirect
		case check.ListDenylist:
			have, limit = sz.Denylist, source.MaxDenylist
		}
		type add struct {
			pattern, scope string
			note           string
		}
		var adds []add
		var removes []add
		if req.Body.Add != nil {
			for _, a := range *req.Body.Add {
				pat, ok := check.Canonical(string(a.Pattern))
				if !ok {
					return errUnprocessable(httpx.CodePatternInvalid, httpx.FieldError{Name: "add", Code: "invalid"})
				}
				if err := check.Pattern(pat, kind); err != nil {
					if err == check.ErrTLDRule {
						return errUnprocessable(httpx.CodeTLDRule, httpx.FieldError{Name: "add", Code: "tld_rule"})
					}
					return errUnprocessable(httpx.CodePatternInvalid, httpx.FieldError{Name: "add", Code: "invalid"})
				}
				scope := ""
				if a.Scope != nil {
					if kind != check.ListNoRedirect {
						return errValidation("scope", "not_applicable")
					}
					scope = string(*a.Scope)
				} else if kind == check.ListNoRedirect {
					scope = "domain"
				}
				if kind == check.ListNoRedirect {
					if slug, found, err := g.CatalogCoveredService(pat, scope); err != nil || found {
						if err != nil {
							return err
						}
						_ = slug // the slug is not in the answer: it names a row of another list, and the code is enough for the page
						return errUnprocessable(httpx.CodeCoversService, httpx.FieldError{Name: "add", Code: "covers_service"})
					}
					// The build merges two rows of one pattern into scope domain when either has it (9.1 item 2), and the override table holds one
					// override per key, so a row of scope domain that a source other than this add gives cannot be narrowed to a host row: the 200
					// would leave every name under it never-proxied (A1C-r2-1). The table's origin names only the first of base, admin and import, so
					// it cannot say whether the add override alone made the domain scope (A1C-r3-2, r3-3, r3-4): any held row of scope domain is
					// refused. A row the table no longer holds may be hidden by a removal that a build has applied, and the removal hides the key
					// from every source, so nothing this route reads shows what the base or the import give for it now. The scope the removal
					// recorded is the table row's at the time of the removal and says nothing about a later release or import run, which may give
					// the name as domain. The host add would drop the removal (one override per key) and let the next build merge that returned
					// domain row with it, with a 200 (A1C2-r1-1, r1-3, r3-2), so a host add over any built removal is refused, whatever it recorded
					// and whoever's row it hid. The way to a narrower row is to delete the admin's own override of the name (its add, or its
					// removal) by its id, wait for the next build, and add it again; a row that the base or an import gives as domain comes back
					// at that build and is refused again, because only an admin's own add narrows.
					if scope == "host" {
						rs, _, found, err := g.CatalogListRow(string(req.List), pat)
						if err != nil {
							return err
						}
						hidden := false
						if !found {
							ov, ovFound, err := g.CatalogOverrideGet(string(target), pat)
							if err != nil {
								return err
							}
							hidden = ovFound && ov.Op == string(audit.CatalogOpRemove)
						}
						if (found && rs == "domain") || hidden {
							return errUnprocessable(httpx.CodePatternInvalid, httpx.FieldError{Name: "add", Code: "scope_narrower"})
						}
					}
				}
				adds = append(adds, add{pat, scope, string(a.Note)})
			}
		}
		if req.Body.Remove != nil {
			for _, r := range *req.Body.Remove {
				pat, ok := check.Canonical(string(r.Pattern))
				if !ok {
					return errUnprocessable(httpx.CodePatternInvalid, httpx.FieldError{Name: "remove", Code: "invalid"})
				}
				if kind == check.ListNoRedirect {
					if ir, err := g.CatalogIranianDomain(pat); err != nil || ir {
						if err != nil {
							return err
						}
						return errUnprocessable(httpx.CodeIranianName, httpx.FieldError{Name: "remove", Code: "iranian"})
					}
				}
				removes = append(removes, add{pattern: pat, note: string(r.Note)})
			}
		}
		// The limit counts the rows the list would hold once the whole request is done: an add of a row the list already holds, or the same name
		// twice, writes nothing (editListRow) and is no growth (A1C-r1-3), a row held in another scope is held too (A1C-r2-2), and a remove of a
		// held row frees its place, so a swap at the cap is no growth (A1C2-r1-2). The adds run before the removes, so a name in both ends removed.
		gone, freed := map[string]bool{}, int64(0)
		for _, r := range removes {
			if gone[r.pattern] {
				continue
			}
			gone[r.pattern] = true
			has, err := g.CatalogListHas(string(req.List), r.pattern)
			if err != nil {
				return err
			}
			if has {
				freed++
			}
		}
		fresh, seen := int64(0), map[string]bool{}
		for _, a := range adds {
			if seen[a.pattern] || gone[a.pattern] {
				continue
			}
			seen[a.pattern] = true
			has, err := g.CatalogListHas(string(req.List), a.pattern)
			if err != nil {
				return err
			}
			if !has {
				fresh++
			}
		}
		if have+fresh-freed > limit {
			return errUnprocessable(httpx.CodePatternInvalid, httpx.FieldError{Name: "add", Code: "limit"})
		}
		added := false // an add changed an override, so the version in force may not hold what was asked
		for _, a := range adds {
			var val any
			if kind == check.ListNoRedirect {
				val = struct {
					Scope string `json:"scope"`
				}{a.scope}
			}
			note := a.note
			changed, err := s.editListRow(g, p.AdminID, string(req.List), target, a.pattern, audit.CatalogOpAdd, val, a.scope, &note)
			if err != nil {
				return err
			}
			added = added || changed
		}
		for _, r := range removes {
			note := r.note
			if _, err := s.editListRow(g, p.AdminID, string(req.List), target, r.pattern, audit.CatalogOpRemove, nil, "", &note); err != nil {
				return err
			}
		}
		if out.Items, err = overrideRows(g); err != nil {
			return err
		}
		// Last, so that as little time as possible passes between the look at the open build and the commit.
		if kind == check.ListNoRedirect && added {
			return s.queueListBuild(g, p.AdminID)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return gen.EditCatalogList200JSONResponse(out), nil
}

// queueListBuild asks the worker for a build, as `:rebuild` does and with its audit row, after an edit that puts a name back on the never-proxied
// list (an add, or the delete of a removal): until a build holds the name, the nodes may still proxy it, and the worker's own look at changed
// inputs is hourly. It is not the admin's ask to refuse, so an open build never fails the edit:
//
//   - a queued one reads the overrides when it runs, so it is enough;
//   - a running one may have read them before this edit, so one more is queued behind it, under a digest of its own (the unique index counts the
//     running row). Edits during the same run fold into that one, so at most one build waits.
//
// A worker that takes the queued row between this look and the commit can miss the edit; the hourly build then brings it, as it did before.
func (s *Server) queueListBuild(g catalogTx, admin uuid.UUID) error {
	params := struct{}{} // what `:rebuild` with no accept_imports stores
	identity := any(params)
	open, found, err := g.CatalogRequestOpenOf([]string{string(audit.CatalogRebuild)}, "")
	if err != nil {
		return err
	}
	if found {
		r, ok, err := g.CatalogRequestGet(open) // the oldest open one: the running one when there are two
		if err != nil {
			return err
		}
		if ok && r.State == "queued" {
			return nil
		}
		identity = struct {
			After uuid.UUID `json:"after"`
		}{open}
	}
	_, err = s.queueRequestAs(g, admin, audit.CatalogRebuild, params, identity, uuid.Nil)
	var refused *httpx.Error
	if errors.As(err, &refused) && refused.Code == httpx.CodeRequestRunning {
		return nil // the one behind the running build is already there
	}
	return err
}

// editListRow brings one row of a catalogue list to the state an edit asks for: scope is the scope the caller means (empty for a remove, and for the
// lists that have none). The override table holds at most one override per target and key, so an override that says something else is dropped first.
// What is then written depends on the table's own row and not on the effective list, because the table is the output of the last build: a row of
// origin `admin` there may exist only because an add override made it, and reading it as held after that override is gone lost the row at the next
// build after a remove and a re-add, with a 200 (A1C-r2-3). The origin is only the first source, though, so no origin proves that the add override is
// the row's only source (A1C-r3-1): a remove is written whenever the table holds the row, and an add is skipped only for a row the base alone gives. A request
// that adds a row and then removes it sees its own first write, as the read is of the override table and not of a snapshot. changed says an
// override was dropped or written.
func (s *Server) editListRow(g catalogTx, admin uuid.UUID, list string, target audit.CatalogOverrideTarget, key string, op audit.CatalogOverrideOp, value any, scope string, note *string) (changed bool, err error) {
	old, found, err := g.CatalogOverrideGet(string(target), key)
	if err != nil {
		return false, err
	}
	if found {
		if old.Op == string(op) && (op == audit.CatalogOpRemove || overrideScope(list, old.Value) == scope) {
			return false, nil // the override that is asked for is already pending
		}
		if err := s.dropOverride(g, admin, old); err != nil {
			return false, err
		}
		changed = true
	}
	rowScope, origin, held, err := g.CatalogListRow(list, key)
	if err != nil {
		return false, err
	}
	if op == audit.CatalogOpAdd {
		// Nothing needs writing only when the base alone is known to give the row at the scope asked. The table's origin is the first of base, admin
		// and import and its scope is the widest of all three, so origin `base` with scope `domain` may be a base host row that the import or an
		// admin add widened: an add of domain over it must be written (A1C-r3-5). A list with no scope has nothing to widen, and a table row of
		// scope `host` is host in every source, so the base's own row is host.
		if held && origin == "base" && (scope == "" || (scope == "host" && rowScope == "host")) {
			return changed, nil
		}
	} else if !held {
		// A remove is written for every row the table holds, whatever its origin: the origin is the first of base, admin and import, so a row of
		// origin `admin` may be given by the import or an Iranian service too, and the next build would bring it back after the add override is
		// gone (A1C-r3-1, r3-4). A remove override of a row nothing else gives changes no build, and the next add drops it.
		return changed, nil
	}
	var raw []byte
	if value != nil {
		if raw, err = json.Marshal(value); err != nil {
			return false, httpx.Internal()
		}
	}
	return true, s.insertOverride(g, admin, target, key, op, raw, note)
}

// overrideScope is the scope an add override of a list holds: the never-proxied list has one, and the build reads a missing scope as domain.
func overrideScope(list string, value []byte) string {
	if list != "no-redirect" {
		return ""
	}
	var v struct {
		Scope string `json:"scope"`
	}
	if json.Unmarshal(value, &v) != nil || v.Scope == "" {
		return "domain"
	}
	return v.Scope
}

// ---- overrides --------------------------------------------------------------------------------------------------------------------------

func overrideRows(g catalogTx) ([]gen.CatalogOverrideRow, error) {
	ovs, err := g.CatalogOverrides()
	if err != nil {
		return nil, err
	}
	out := make([]gen.CatalogOverrideRow, 0, len(ovs))
	for _, o := range ovs {
		out = append(out, overrideRowOf(o))
	}
	return out, nil
}

// ListCatalogOverrides is GET /catalog/overrides.
func (s *Server) ListCatalogOverrides(ctx context.Context, _ gen.ListCatalogOverridesRequestObject) (gen.ListCatalogOverridesResponseObject, error) {
	var out gen.CatalogOverrideList
	err := s.catalogRead(ctx, func(g catalogTx) (e error) { out.Items, e = overrideRows(g); return })
	if err != nil {
		return nil, err
	}
	return gen.ListCatalogOverrides200JSONResponse(out), nil
}

// DeleteCatalogOverride is DELETE /catalog/overrides/{id}. The `add` of a service that the build has already made is permanent: a profile may hold
// the service, so the way out is to deprecate it (8.6).
func (s *Server) DeleteCatalogOverride(ctx context.Context, req gen.DeleteCatalogOverrideRequestObject) (gen.DeleteCatalogOverrideResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	err = s.catalogWriteAuditLast(ctx, func(g catalogTx) error {
		o, ok, err := g.CatalogOverrideByID(req.Id)
		if err != nil || !ok {
			return orNotFound(err, ok)
		}
		if o.Target == "service" && o.Op == "add" {
			if _, built, err := g.CatalogAdminServiceGet(o.Key); err != nil || built {
				if err != nil {
					return err
				}
				return errConflict(httpx.CodeServicePermanent)
			}
			// The domains the admin gave the pending service go with it. Left behind they would attach to the next service of the slug with no check,
			// and make a later create of the same slug and domain collide with a row nobody can see.
			ovs, err := g.CatalogOverrides()
			if err != nil {
				return err
			}
			for _, d := range ovs {
				if d.Target == "service_domain" && strings.HasPrefix(d.Key, o.Key+"/") {
					if err := s.dropOverride(g, p.AdminID, d); err != nil {
						return err
					}
				}
			}
		}
		if err := s.dropOverride(g, p.AdminID, o); err != nil {
			return err
		}
		// A delete can restore a state an edit would have refused (a domain another service took, a service that is no longer Iranian with an Iranian
		// domain, a list over its limit). The state is judged as it is after the delete, and a refusal rolls the whole transaction back.
		if err := s.judgeAfterDelete(g, o); err != nil {
			return err
		}
		if o.Target == "no_redirect" && o.Op == "remove" {
			return s.queueListBuild(g, p.AdminID)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return gen.DeleteCatalogOverride204Response{}, nil
}

// judgeAfterDelete refuses a delete of an override whose effect, once undone, breaks a rule that the edit routes enforce. It reads the effective state,
// which already lacks the deleted row.
func (s *Server) judgeAfterDelete(g catalogTx, o store.CatalogOverride) error {
	switch {
	case o.Target == "service_domain" && o.Op == "remove":
		// The domain is the service's again: it must be one an add would have been allowed.
		slug, pat, _ := strings.Cut(o.Key, "/")
		if _, refusal, err := s.domainRefusal(g, slug, pat); err != nil || refusal != nil {
			if err != nil {
				return err
			}
			return refusal
		}
		cur, ok, err := serviceDetail(g, slug)
		if err != nil || !ok {
			return err
		}
		if !cur.Iranian {
			if ir, err := iranianName(g, pat); err != nil || ir {
				if err != nil {
					return err
				}
				return errUnprocessable(httpx.CodeIranianName, httpx.FieldError{Name: "domains", Code: "iranian"})
			}
		}
		sz, err := g.CatalogSizes()
		if err != nil {
			return err
		}
		if len(cur.Domains) > source.MaxServiceDomains || sz.ServiceDomains > source.MaxServiceDomainsTotal {
			return errUnprocessable(httpx.CodeDomainRefused, httpx.FieldError{Name: "domains", Code: "limit"})
		}
	case o.Target == "service":
		// Undoing a change of `iranian` can leave a service that is not Iranian with a domain that is. An override that does not set it cannot.
		var undone svcValue
		if len(o.Value) > 0 {
			_ = json.Unmarshal(o.Value, &undone)
		}
		if undone.Iranian == nil {
			return nil
		}
		cur, ok, err := serviceDetail(g, o.Key)
		if err != nil || !ok || cur.Iranian {
			return err
		}
		for _, d := range cur.Domains {
			if ir, err := iranianName(g, string(d.Pattern)); err != nil || ir {
				if err != nil {
					return err
				}
				return errUnprocessable(httpx.CodeIranianName, httpx.FieldError{Name: "iranian", Code: "iranian"})
			}
		}
	case o.Target == "no_redirect" && o.Op == "add":
		// The pending add is gone. When nothing else keeps the name on the effective list (a table row, or a row of scope domain above it), that is a
		// removal of the name as far as the next build goes: an Iranian service that gives the name needs it there, and the list's remove path refuses
		// the same state with the same code. An add of a name the table already holds is redundant, and undoing it changes nothing the build sees.
		stays, err := g.CatalogNoRedirectCovers(o.Key)
		if err != nil || stays {
			return err
		}
		if ir, err := g.CatalogIranianDomain(o.Key); err != nil || ir {
			if err != nil {
				return err
			}
			return errUnprocessable(httpx.CodeIranianName, httpx.FieldError{Name: "remove", Code: "iranian"})
		}
	case o.Op == "remove":
		// The row that the removal hid comes back at the next build, whether the table still holds it or a build has already dropped it. A dropped
		// row leaves nothing to read, so neither check below may depend on the table holding it (A1C2-r2-2).
		list := map[string]string{"no_redirect": "no-redirect", "protected": "protected", "infra_denylist": "infra-denylist"}[o.Target]
		held := false
		if list != "" {
			var err error
			if held, err = g.CatalogListHas(list, o.Key); err != nil {
				return err
			}
		}
		// A never-proxied row that comes back must not cover a base or admin domain of a service that is not Iranian: the edit route refuses to add such
		// a row, and the admin may have added the domain while the removal hid the row. The build would otherwise drop the domain at the next release.
		// The scope is the table row's while it is there. A removal that a build has applied hides the row from every source, so nothing this route
		// reads shows what the base or the import give for the name now, and a release or an import run may give it as domain: the row is then judged
		// as scope domain, the same fail-closed rule the host add applies over a built removal (A1C2-r3-2, A1C3-r1-1, r1-3). The removal records no
		// scope, because nothing could trust it later.
		// The table cannot tell a removal that hid only the admin's own add (add, build, remove, build) from one that hid a row of the base or the
		// import, so such a stale removal is refused too while a service domain covers the name or its list is full; the admin frees the place or drops
		// the service domain first, then deletes the removal. That is the cost of failing closed (A1C2-r3-1).
		if o.Target == "no_redirect" {
			scope, found, err := g.CatalogNoRedirectScope(o.Key)
			if err != nil {
				return err
			}
			if !found {
				scope = "domain"
			}
			if _, covered, err := g.CatalogCoveredService(o.Key, scope); err != nil || covered {
				if err != nil {
					return err
				}
				return errUnprocessable(httpx.CodeCoversService, httpx.FieldError{Name: "add", Code: "covers_service"})
			}
		}
		// A removed row is back: the list must still fit its limit. The sizes count the table less the pending removes, so a row that a build has
		// already dropped is in neither and is added here.
		sz, err := g.CatalogSizes()
		if err != nil {
			return err
		}
		back := int64(0)
		if list != "" && !held {
			back = 1
		}
		over := false
		switch o.Target {
		case "no_redirect":
			over = sz.NoRedirect+back > source.MaxNoRedirect
		case "protected":
			over = sz.Protected+back > int64(source.MaxProtected)
		case "infra_denylist":
			over = sz.Denylist+back > int64(source.MaxDenylist)
		}
		if over {
			return errUnprocessable(httpx.CodePatternInvalid, httpx.FieldError{Name: "add", Code: "limit"})
		}
	}
	return nil
}

// ---- coverage and GeoIP -----------------------------------------------------------------------------------------------------------------

// GetCatalogCoverage is GET /catalog/coverage: the current version's gate lines, and the services by category, the Iranian ones and the ones with
// one domain, read from the tables the build made.
func (s *Server) GetCatalogCoverage(ctx context.Context, _ gen.GetCatalogCoverageRequestObject) (gen.GetCatalogCoverageResponseObject, error) {
	out := gen.CatalogCoverage{Gate: []gen.CatalogGateLine{}, Categories: []gen.CatalogCategoryCoverage{}}
	out.Iranian = []struct {
		Domains gen.CatalogCount `json:"domains"`
		NameEn  string           `json:"name_en"`
		NameFa  string           `json:"name_fa"`
		Slug    gen.CatalogSlug  `json:"slug"`
	}{}
	out.OneDomain = []struct {
		SingleReviewed bool            `json:"single_reviewed"`
		Slug           gen.CatalogSlug `json:"slug"`
	}{}
	err := s.catalogRead(ctx, func(g catalogTx) error {
		v, rep, have, err := currentReport(g)
		if err != nil {
			return err
		}
		if have {
			out.Version = &v.Version
			out.Gate = gateLines(rep)
		}
		samples := s7Samples(v.Report)
		cats, err := g.CatalogCategoriesAll()
		if err != nil {
			return err
		}
		svcs, err := g.CatalogAdminServices("", "", "", "", "", source.MaxServices)
		if err != nil {
			return err
		}
		per := map[string]*gen.CatalogCategoryCoverage{}
		for _, c := range cats {
			per[c.ID] = &gen.CatalogCategoryCoverage{Id: c.ID}
		}
		for _, sv := range svcs {
			if c := per[sv.Category]; c != nil {
				c.Services++
				if sv.Domains == 1 {
					c.OneDomain++
				}
				if sv.Iranian {
					c.Iranian++
				}
			}
			if sv.Iranian {
				out.Iranian = append(out.Iranian, struct {
					Domains gen.CatalogCount `json:"domains"`
					NameEn  string           `json:"name_en"`
					NameFa  string           `json:"name_fa"`
					Slug    gen.CatalogSlug  `json:"slug"`
				}{gen.CatalogCount(sv.Domains), sv.NameEN, sv.NameFA, gen.CatalogSlug(sv.Slug)})
			}
			if sv.Domains == 1 {
				out.OneDomain = append(out.OneDomain, struct {
					SingleReviewed bool            `json:"single_reviewed"`
					Slug           gen.CatalogSlug `json:"slug"`
				}{singleReviewed(rep, sv.Slug, samples), gen.CatalogSlug(sv.Slug)})
			}
		}
		for _, c := range cats {
			out.Categories = append(out.Categories, *per[c.ID])
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return gen.GetCatalogCoverage200JSONResponse(out), nil
}

// GetCatalogGeoip is GET /catalog/geoip: the files in use, one per kind, and when the class tries next. The size of a file is the GeoIP
// service's to know and is left out until that service is wired to the admin.
func (s *Server) GetCatalogGeoip(ctx context.Context, _ gen.GetCatalogGeoipRequestObject) (gen.GetCatalogGeoipResponseObject, error) {
	out := gen.CatalogGeoip{Files: []gen.CatalogGeoipFile{}}
	err := s.catalogRead(ctx, func(g catalogTx) error {
		fs, err := g.CatalogGeoipFiles()
		if err != nil {
			return err
		}
		for _, f := range fs {
			row := gen.CatalogGeoipFile{Kind: gen.CatalogGeoipFileKind(f.Kind), Version: f.Version, BuiltAt: f.BuiltAt.UTC(), Active: f.Active}
			// The size is the open file's, so it is shown for the file in use and left out when this process has no reader or the file is not open.
			if k, ok := geoipKind(f.Kind); ok && f.Active && s.d.GeoIP != nil {
				if n := s.d.GeoIP.Size(k); n > 0 {
					row.SizeBytes = &n
				}
			}
			out.Files = append(out.Files, row)
		}
		classes, err := g.UpdateStatusAll()
		if err != nil {
			return err
		}
		for _, c := range classes {
			if c.Class == "geoip" {
				out.NextTryAt = timePtr(c.NextTryAt)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return gen.GetCatalogGeoip200JSONResponse(out), nil
}

// LookupCatalogGeoip is GET /catalog/geoip/lookup?addr=: what the files say about one address, for the test box of the GeoIP tab. The address is
// not logged, stored or audited; it is read from the query, looked up and dropped.
func (s *Server) LookupCatalogGeoip(_ context.Context, req gen.LookupCatalogGeoipRequestObject) (gen.LookupCatalogGeoipResponseObject, error) {
	if s.d.GeoIP == nil {
		return nil, httpx.Unavailable()
	}
	a, err := netip.ParseAddr(strings.TrimSpace(req.Params.Addr))
	if err != nil || a.Zone() != "" {
		return nil, errValidation("addr", "invalid")
	}
	a = a.Unmap()
	info := s.d.GeoIP.Lookup(netip.PrefixFrom(a, a.BitLen()))
	out := gen.CatalogGeoipLookup{Addr: a.String()}
	if info.Country != "" {
		out.Country = &info.Country
	}
	if info.City != "" {
		out.City = &info.City
	}
	if info.ASN != 0 {
		n := int64(info.ASN)
		out.Asn = &n
		if name := s.d.GeoIP.NetworkName(info.ASN); name != "" {
			out.Network = &name
		}
	}
	return gen.LookupCatalogGeoip200JSONResponse(out), nil
}

// geoipKind maps the kind words of geoip_versions and of the API to the kinds of the reader. A function and not a package-level map, so no
// mutable state is shared between requests.
func geoipKind(word string) (geoip.Kind, bool) {
	switch word {
	case "city":
		return geoip.KindCity, true
	case "country":
		return geoip.KindCountry, true
	case "asn":
		return geoip.KindASN, true
	}
	return "", false
}
