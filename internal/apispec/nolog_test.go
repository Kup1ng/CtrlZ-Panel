package apispec_test

import (
	"fmt"
	"sort"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/Kup1ng/CtrlZ-Panel/api"
)

// X3 of p7-admin-ops 13.2 (D19, T-333): no admin operation returns a query row, a source address or a per-domain count. The administrator
// does not see what a tenant looked up, and a page that listed users with the last domain each asked for would break that promise without
// touching ClickHouse. First, the admin server has no ClickHouse connection of its own: internal/lint TestClickHouseIsImportedByFourPlacesOnly
// keeps the driver out of internal/adminapi and internal/store, and TestTheAdminServerReadsNoUsersStatistics there holds the other half of P5
// A9: no analytics package in the admin server and no read of a user's statistics in Postgres. Second, this test: no schema of the admin document, request or response, has a property named like a log field, unless
// the property is on the list below with the reason it is not one. A new field with such a name fails until a reviewer reads the reason
// written for it.
//
// The vocabulary is the words a log row, or a count made from log rows, is made of. A property name is cut at its underscores and a word of it
// is matched as a whole word, singular or plural, so `last_domain`, `top_domains`, `last_qname`, `query_log` and `recent_queries` are caught as
// `domain`, `qname` and `query` are. An address is a log field only when the name says whose it is (`client_ips`, `source_address`, `remote_ip`):
// the plain word would refuse every address of a node (`dns_advertised_ip` is the address a node listens on, not the address of anyone's device)
// and every cap that counts addresses (`max_authorized_ips`). A substring match would refuse more still, and the exact match of whole names that
// this test used before let every compound name through.
func logFieldWords() (log, address, owner map[string]bool) {
	log = map[string]bool{"qname": true, "qtype": true, "query": true, "fqdn": true, "domain": true, "answer": true, "rcode": true, "agent": true, "device": true}
	address = map[string]bool{"ip": true, "addr": true, "address": true}
	owner = map[string]bool{"client": true, "source": true, "src": true, "remote": true, "user": true, "caller": true, "visitor": true, "last": true}
	return
}

// logFieldWord is the word of a property name that makes it a log field, or "". "queries" is the plural of "query" and "domains" of "domain".
func logFieldWord(name string) string {
	log, address, owner := logFieldWords()
	var hasAddress, hasOwner string
	for _, w := range strings.Split(strings.ToLower(name), "_") {
		for _, form := range []string{w, strings.TrimSuffix(w, "s"), strings.TrimSuffix(w, "es"), strings.TrimSuffix(w, "ies") + "y"} {
			switch {
			case log[form]:
				return form
			case address[form]:
				hasAddress = form
			case owner[form]:
				hasOwner = form
			}
		}
	}
	if hasAddress != "" && hasOwner != "" {
		return hasOwner + " " + hasAddress
	}
	if name == "ip" {
		// The bare name, as AuditRow has it: whose address it is depends on the schema, so it is always read by a reviewer.
		return name
	}
	return ""
}

// notLogFields are the properties that carry a log-shaped name and are not log data, each with the reason, keyed by the schema (or by
// "METHOD /path" for an inline one) and the path of the property inside it (`Schema.parent.property`: an exemption names one property and does not
// cover another of the same name under another parent). A third kind of reason needs a reviewer.
func notLogFields() map[string]string {
	return map[string]string{
		"AuditRow.ip":                          "the address the administrator signed in from, written by the console itself into audit_log (P1); never a tenant's address",
		"FreeCounterRow.rcode":                 "the free DNS counters are totals for one node, bucket, transport and outcome (P4 8); they name no domain and no source",
		"CatalogServiceRow.domain_count":       "how many domains the catalogue's own service lists (P6); the catalogue is the owner's data, not a tenant's lookups",
		"CatalogServiceDetail.domains":         "the domains of one catalogue service, as the owner curates them (P6)",
		"CatalogServiceCreate.domains":         "the domains the owner types when making a catalogue service (P6)",
		"CatalogCoverage.iranian.domains":      "how many catalogue domains a coverage run matched (P6); a count over the catalogue, not over lookups",
		"CatalogCoverage.one_domain":           "how many catalogue categories hold one domain (P6); a count over the catalogue, not over lookups",
		"CatalogCategoryCoverage.one_domain":   "the same count for one catalogue category (P6)",
		"AdminEndpointRow.first_query_at":      "the instant of the Endpoint's first answered query (P7 8); a time and no more: no name, no source address, no count of any domain",
		"AdminEndpointRow.last_query_at":       "the instant of the Endpoint's last answered query (P7 8); a time and no more: no name, no source address, no count of any domain",
		"NodeView.panel_source_ip":             "the address a node, a server of the operator, reached the panel from when it was enrolled (p6-ops 9.5, P4 10.1: the node page shows it); never a tenant's device and no part of any lookup",
		"AdminFeedbackContext.reported_domain": "the one domain a tenant chose to send with a false positive or false negative report (P5 8.7, T-306); the admin response never names it `domain` (D19)",
	}
}

// logFieldProblems lists every property of the document that has a log-shaped name and is not in notLogFields, and every entry of notLogFields
// that matched nothing (a stale exemption would hide a later field of the same name).
func logFieldProblems(doc []byte, exempt map[string]string) ([]string, error) {
	var root map[string]any
	if err := yaml.Unmarshal(doc, &root); err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var problems []string
	var walk func(path string, n any)
	walk = func(path string, n any) {
		switch v := n.(type) {
		case map[string]any:
			for k, c := range v {
				if k != "properties" {
					walk(path, c)
					continue
				}
				props, ok := c.(map[string]any)
				if !ok {
					continue
				}
				for name, sub := range props {
					key := path + "." + name
					if logFieldWord(name) != "" {
						seen[key] = true
						if _, ok := exempt[key]; !ok {
							problems = append(problems, key+" has the name of a log field")
						}
					}
					walk(key, sub)
				}
			}
		case []any:
			for _, c := range v {
				walk(path, c)
			}
		}
	}
	if comps, ok := root["components"].(map[string]any); ok {
		if schemas, ok := comps["schemas"].(map[string]any); ok {
			for name, s := range schemas {
				walk(name, s)
			}
		}
	}
	if paths, ok := root["paths"].(map[string]any); ok {
		for p, item := range paths {
			ops, _ := item.(map[string]any)
			for method, op := range ops {
				// A $ref'd schema is judged under its own name above; only what is written inline under the operation is judged here.
				walk(strings.ToUpper(method)+" "+p, op)
			}
		}
	}
	for key := range exempt {
		if !seen[key] {
			problems = append(problems, key+" is exempt but the document has no such property")
		}
	}
	sort.Strings(problems)
	return problems, nil
}

func TestNoAdminSchemaCarriesALogField(t *testing.T) {
	problems, err := logFieldProblems(api.Admin(), notLogFields())
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range problems {
		t.Error(p)
	}
}

// TestNoLogFieldLintCanFail feeds the check a document with a field of each kind, so a change that stops it reading properties, or that
// stops it reading inline schemas, is found here and not in a review of the real document.
func TestNoLogFieldLintCanFail(t *testing.T) {
	doc := []byte(`
paths:
  /x:
    get:
      responses:
        "200":
          content:
            application/json:
              schema:
                type: object
                properties:
                  last_domain: {type: string}
                  client_ip: {type: string}
                  top_domains: {type: array, items: {type: string}}
                  client_ips: {type: array, items: {type: string}}
                  source_address: {type: string}
                  max_authorized_ips: {type: integer}
                  dns_advertised_ip: {type: string}
components:
  schemas:
    Row:
      type: object
      properties:
        qname: {type: string}
        nested:
          type: array
          items:
            type: object
            properties:
              domain: {type: string}
    Other:
      type: object
      properties:
        parent:
          type: object
          properties:
            qname: {type: string}
`)
	got, err := logFieldProblems(doc, map[string]string{"Gone.ip": "stale", "Row.nested.domain": "reason"})
	if err != nil {
		t.Fatal(err)
	}
	// A word of a compound name is caught, a cap or a node address is not, and the exemption of one nested property is its own: it does not
	// cover `qname` under another parent.
	want := []string{
		"GET /x.client_ip has the name of a log field",
		"GET /x.client_ips has the name of a log field",
		"GET /x.last_domain has the name of a log field",
		"GET /x.source_address has the name of a log field",
		"GET /x.top_domains has the name of a log field",
		"Gone.ip is exempt but the document has no such property",
		"Other.parent.qname has the name of a log field",
		"Row.qname has the name of a log field",
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("got %q, want %q", got, want)
	}
	// An exemption with a reason turns one problem off and nothing else.
	got, _ = logFieldProblems(doc, map[string]string{"Row.qname": "reason"})
	for _, p := range got {
		if strings.HasPrefix(p, "Row.qname") {
			t.Fatalf("an exempt property is still reported: %q", p)
		}
	}
	if len(got) != 7 {
		t.Fatalf("got %q", got)
	}
}

// TestTheTenantFeedbackListCarriesNoContext is T-306 from the contract side: the domain a tenant sent with a false positive report is for the
// administrator only. The tenant document's own list of feedback has no `context`, so the page of /support cannot show it and a reply to a
// report cannot echo it. The behavioural half is internal/api TestFalseReportsReachOnlyTheAdmin.
func TestTheTenantFeedbackListCarriesNoContext(t *testing.T) {
	var root map[string]any
	if err := yaml.Unmarshal(api.Tenant(), &root); err != nil {
		t.Fatal(err)
	}
	schemas := root["components"].(map[string]any)["schemas"].(map[string]any)
	item, ok := schemas["FeedbackItem"].(map[string]any)
	if !ok {
		t.Fatal("the tenant document has no FeedbackItem")
	}
	// Every property at any depth, through $ref and through items, allOf and the like: a `context` nested one level down is as much the leak.
	var names []string
	seen := map[string]bool{}
	var walk func(n any)
	walk = func(n any) {
		switch v := n.(type) {
		case map[string]any:
			if ref, ok := v["$ref"].(string); ok && !seen[ref] {
				seen[ref] = true
				walk(schemas[strings.TrimPrefix(ref, "#/components/schemas/")])
			}
			for k, c := range v {
				if k == "properties" {
					if props, ok := c.(map[string]any); ok {
						for name := range props {
							names = append(names, name)
						}
					}
				}
				walk(c)
			}
		case []any:
			for _, c := range v {
				walk(c)
			}
		}
	}
	walk(item)
	if len(names) == 0 {
		t.Fatal("FeedbackItem has no properties, so the check proves nothing")
	}
	for _, name := range names {
		if name == "context" || name == "domain" || name == "reported_domain" {
			t.Errorf("FeedbackItem carries %q: the context of a report is the administrator's alone", name)
		}
	}
}
