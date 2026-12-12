package importer

import (
	"crypto/sha256"
	"encoding/json"
	"slices"
	"strings"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/base"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/build"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/check"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// The admin's overrides (3.2 item 8) reach the build in the shapes below. The routes of 15.1 (A1) write a `catalog_overrides` row in exactly these; the
// importer reads them and judges nothing but the shape, because the route already checked each (domain_refused, iranian_name and the rest). A row that
// does not read is skipped and counted in the report's issues, so one bad row never stops a build.
//
//	target service         key slug               op add    value ServiceValue       a service of origin admin (its wire id is allocated here, from 1,000,000: allocAdminIDs)
//	                                              op set    value ServiceValue       fields of a service of the base or of the admin; absent fields keep
//	target service_domain  key "slug/pattern"     op add    value {"kind":"domain"|"full"}
//	                                              op remove (no value)
//	target alias           key alias              op add    value {"slug": "..."}
//	                                              op remove
//	target protected, infra_denylist  key pattern op add / remove
//	target no_redirect     key pattern            op add    value {"scope":"domain"|"host"}  / remove
//
// ServiceValue is the JSON of a service. Pointer fields are the ones `set` may leave out.
type ServiceValue struct {
	WireID         uint32    `json:"wire_id,omitempty"`
	Category       *string   `json:"category,omitempty"`
	NameEN         *string   `json:"name_en,omitempty"`
	NameFA         *string   `json:"name_fa,omitempty"`
	Iranian        *bool     `json:"iranian,omitempty"`
	Risk           *bool     `json:"risk,omitempty"`
	AllowedRegions *[]string `json:"allowed_regions,omitempty"`
	Logo           *string   `json:"logo,omitempty"`
	Aliases        []string  `json:"aliases,omitempty"`
	// State is "deprecated" to retire a service by hand (8.6: "or when the admin says so").
	State *string `json:"state,omitempty"`
}

// overrideSet is the overrides as the build and the release use them.
type overrideSet struct {
	build build.Overrides
	// set holds the fields of `service` rows that the release applies to the rows it writes (risk, regions, state, aliases): they change no table.
	set map[string]ServiceValue
	// aliasAdd and aliasRemove are the alias overrides, by alias.
	aliasAdd    map[string]string
	aliasRemove map[string]bool
	digest      []byte
	issues      []string
}

// allocAdminIDs gives each admin service its wire id (8.1: the next id from check.FirstAdminID). The route writes no id, because two requests could
// pick the same one; the build is the one place that sees every id. A slug that already has a row keeps its id for good (history is the panel's
// "a slug and an id never change"); a new slug takes the next free id, in the order the admin created them (then by slug, so a tie stays stable).
// An id the value itself names (an older row) is honoured when it is an admin id, so no row is renumbered.
func allocAdminIDs(rows []store.CatalogOverride, known map[string]uint32) map[string]uint32 {
	ids := map[string]uint32{}
	last := uint32(check.FirstAdminID - 1)
	for _, id := range known {
		if id > last {
			last = id
		}
	}
	var fresh []store.CatalogOverride
	for _, r := range rows {
		if r.Target != "service" || r.Op != "add" {
			continue
		}
		if id, ok := known[r.Key]; ok {
			ids[r.Key] = id
			continue
		}
		var v ServiceValue
		if json.Unmarshal(r.Value, &v) == nil && v.WireID >= check.FirstAdminID {
			ids[r.Key] = v.WireID
			last = max(last, v.WireID)
			continue
		}
		fresh = append(fresh, r)
	}
	slices.SortFunc(fresh, func(a, b store.CatalogOverride) int {
		if c := a.CreatedAt.Compare(b.CreatedAt); c != 0 {
			return c
		}
		return strings.Compare(a.Key, b.Key)
	})
	for _, r := range fresh {
		last++
		ids[r.Key] = last
	}
	return ids
}

// readOverrides turns the rows into the build's inputs. known maps a slug to the wire id the panel has recorded for it (the services of the
// version in force), so an admin service keeps its id across builds.
func readOverrides(rows []store.CatalogOverride, known map[string]uint32) overrideSet {
	o := overrideSet{set: map[string]ServiceValue{}, aliasAdd: map[string]string{}, aliasRemove: map[string]bool{}}
	sorted := slices.Clone(rows)
	slices.SortFunc(sorted, func(a, b store.CatalogOverride) int {
		if c := strings.Compare(a.Target, b.Target); c != 0 {
			return c
		}
		return strings.Compare(a.Key, b.Key)
	})
	h := sha256.New()
	for _, r := range sorted {
		h.Write([]byte(r.Target + "\x00" + r.Key + "\x00" + r.Op + "\x00"))
		h.Write(r.Value)
		h.Write([]byte{'\n'})
	}
	o.digest = h.Sum(nil)

	adminIDs := allocAdminIDs(sorted, known)
	admin := map[string]*check.Service{}
	var adminOrder []string
	for _, r := range sorted {
		if r.Target == "service" && r.Op == "add" {
			var v ServiceValue
			if json.Unmarshal(r.Value, &v) != nil || v.Category == nil || v.NameEN == nil || v.NameFA == nil {
				o.issues = append(o.issues, "override service: unreadable")
				continue
			}
			s := &check.Service{Slug: r.Key, WireID: adminIDs[r.Key], Category: *v.Category, NameEN: *v.NameEN, NameFA: *v.NameFA, NameFAReviewed: true,
				Origin: check.OriginAdmin, Aliases: v.Aliases}
			if v.Iranian != nil {
				s.Iranian = *v.Iranian
			}
			if v.Logo != nil {
				s.Logo = *v.Logo
			}
			admin[r.Key] = s
			adminOrder = append(adminOrder, r.Key)
			o.set[r.Key] = v
		}
	}
	for _, r := range sorted {
		switch r.Target {
		case "service":
			if r.Op != "set" {
				continue
			}
			var v ServiceValue
			if json.Unmarshal(r.Value, &v) != nil {
				o.issues = append(o.issues, "override service: unreadable")
				continue
			}
			if s := admin[r.Key]; s != nil {
				// a `set` of an admin service edits the service the `add` made.
				if v.Category != nil {
					s.Category = *v.Category
				}
				if v.NameEN != nil {
					s.NameEN = *v.NameEN
				}
				if v.NameFA != nil {
					s.NameFA = *v.NameFA
				}
				if v.Iranian != nil {
					s.Iranian = *v.Iranian
				}
				if v.Logo != nil {
					s.Logo = *v.Logo
				}
			}
			cur := o.set[r.Key]
			mergeValue(&cur, v)
			o.set[r.Key] = cur
		case "service_domain":
			// Slugs and patterns hold neither '/' nor a space; the route and the store's SQL cut on the same '/'.
			slug, pattern, ok := strings.Cut(r.Key, "/")
			if !ok {
				o.issues = append(o.issues, "override service_domain: bad key")
				continue
			}
			switch r.Op {
			case "add":
				var v struct {
					Kind check.DomainKind `json:"kind"`
				}
				if json.Unmarshal(r.Value, &v) != nil || (v.Kind != check.KindDomain && v.Kind != check.KindFull) {
					o.issues = append(o.issues, "override service_domain: unreadable")
					continue
				}
				d := check.Domain{Pattern: pattern, Kind: v.Kind, Origin: check.OriginAdmin, State: check.StateUnknown}
				if s := admin[slug]; s != nil {
					s.Domains = append(s.Domains, d)
				} else {
					if o.build.DomainAdd == nil {
						o.build.DomainAdd = map[string][]check.Domain{}
					}
					o.build.DomainAdd[slug] = append(o.build.DomainAdd[slug], d)
				}
			case "remove":
				if o.build.DomainRemove == nil {
					o.build.DomainRemove = map[string][]string{}
				}
				o.build.DomainRemove[slug] = append(o.build.DomainRemove[slug], pattern)
			}
		case "alias":
			switch r.Op {
			case "add":
				var v struct {
					Slug string `json:"slug"`
				}
				if json.Unmarshal(r.Value, &v) != nil || v.Slug == "" {
					o.issues = append(o.issues, "override alias: unreadable")
					continue
				}
				o.aliasAdd[r.Key] = v.Slug
			case "remove":
				o.aliasRemove[r.Key] = true
			}
		case "protected":
			if r.Op == "add" {
				o.build.ProtectedAdd = append(o.build.ProtectedAdd, r.Key)
			} else if r.Op == "remove" {
				o.build.ProtectedRemove = append(o.build.ProtectedRemove, r.Key)
			}
		case "infra_denylist":
			if r.Op == "add" {
				o.build.DenylistAdd = append(o.build.DenylistAdd, r.Key)
			} else if r.Op == "remove" {
				o.build.DenylistRemove = append(o.build.DenylistRemove, r.Key)
			}
		case "no_redirect":
			switch r.Op {
			case "add":
				var v struct {
					Scope check.Scope `json:"scope"`
				}
				if json.Unmarshal(r.Value, &v) != nil || (v.Scope != check.ScopeDomain && v.Scope != check.ScopeHost) {
					o.issues = append(o.issues, "override no_redirect: unreadable")
					continue
				}
				o.build.NoRedirectAdd = append(o.build.NoRedirectAdd, check.Row{Pattern: r.Key, Scope: v.Scope, Origin: check.OriginAdmin})
			case "remove":
				o.build.NoRedirectRemove = append(o.build.NoRedirectRemove, r.Key)
			}
		}
	}
	for _, slug := range adminOrder {
		o.build.Services = append(o.build.Services, *admin[slug])
	}
	return o
}

// mergeValue overlays the fields v names onto cur.
func mergeValue(cur *ServiceValue, v ServiceValue) {
	if v.Category != nil {
		cur.Category = v.Category
	}
	if v.NameEN != nil {
		cur.NameEN = v.NameEN
	}
	if v.NameFA != nil {
		cur.NameFA = v.NameFA
	}
	if v.Iranian != nil {
		cur.Iranian = v.Iranian
	}
	if v.Risk != nil {
		cur.Risk = v.Risk
	}
	if v.AllowedRegions != nil {
		cur.AllowedRegions = v.AllowedRegions
	}
	if v.Logo != nil {
		cur.Logo = v.Logo
	}
	if v.State != nil {
		cur.State = v.State
	}
}

// applySets returns the base with the fields of the `set` overrides applied to its services (a copy: the parsed base is the revision's and is shared).
// Only the fields a table depends on (category, iranian) and the names are applied here; risk, regions and state are written to the rows by the release.
func applySets(b *base.Base, sets map[string]ServiceValue) *base.Base {
	if len(sets) == 0 {
		return b
	}
	nb := *b
	nb.Services = slices.Clone(b.Services)
	for i := range nb.Services {
		v, ok := sets[nb.Services[i].Slug]
		if !ok {
			continue
		}
		s := &nb.Services[i]
		if v.Category != nil {
			s.Category = *v.Category
		}
		if v.NameEN != nil {
			s.NameEN = *v.NameEN
		}
		if v.NameFA != nil {
			s.NameFA = *v.NameFA
			s.NameFAReviewed = true
		}
		if v.Iranian != nil {
			s.Iranian = *v.Iranian
		}
		if v.Logo != nil {
			s.Logo = *v.Logo
		}
	}
	return &nb
}
