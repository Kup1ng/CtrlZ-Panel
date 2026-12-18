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
// touching ClickHouse. Two things hold it. First, the admin server cannot read the analytics store at all (the import lint of P5 A9 keeps the
// driver and internal/analytics out of internal/adminapi and internal/store's admin methods). Second, this test: no schema of the admin
// document, request or response, has a property named like a log field, unless the property is on the list below with the reason it is not
// one. A new field with such a name fails until a reviewer reads the reason written for it.
//
// The names are the ones a log row, or a count made from log rows, is made of. They are matched exactly, because a substring match would
// refuse `dns_advertised_ip` of a node, which is the address a node listens on and not the address of anyone's device.
func logFieldNames() map[string]bool {
	return map[string]bool{
		"qname": true, "qtype": true, "query": true, "queries": true, "query_count": true, "queries_count": true,
		"domain": true, "domains": true, "domain_count": true, "reported_domain": true, "fqdn": true,
		"source_ip": true, "src_ip": true, "client_ip": true, "remote_ip": true, "client_addr": true, "ip": true, "ip_address": true,
		"hits": true, "answers": true, "rcode": true, "user_agent": true, "device_id": true,
	}
}

// notLogFields are the properties that carry a log-shaped name and are not log data, each with the reason, keyed by the schema (or by
// "METHOD /path" for an inline one) and the property. A third kind of reason needs a reviewer.
func notLogFields() map[string]string {
	return map[string]string{
		"AuditRow.ip":                          "the address the administrator signed in from, written by the console itself into audit_log (P1); never a tenant's address",
		"FreeCounterRow.rcode":                 "the free DNS counters are totals for one node, bucket, transport and outcome (P4 8); they name no domain and no source",
		"CatalogServiceRow.domain_count":       "how many domains the catalogue's own service lists (P6); the catalogue is the owner's data, not a tenant's lookups",
		"CatalogServiceDetail.domains":         "the domains of one catalogue service, as the owner curates them (P6)",
		"CatalogServiceCreate.domains":         "the domains the owner types when making a catalogue service (P6)",
		"CatalogCoverage.domains":              "how many catalogue domains a coverage run matched (P6); a count over the catalogue, not over lookups",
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
	names := logFieldNames()
	var problems []string
	var walk func(container string, n any)
	walk = func(container string, n any) {
		switch v := n.(type) {
		case map[string]any:
			if props, ok := v["properties"].(map[string]any); ok {
				for name := range props {
					if !names[name] {
						continue
					}
					key := container + "." + name
					seen[key] = true
					if _, ok := exempt[key]; !ok {
						problems = append(problems, key+" has the name of a log field")
					}
				}
			}
			for _, c := range v {
				walk(container, c)
			}
		case []any:
			for _, c := range v {
				walk(container, c)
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
`)
	got, err := logFieldProblems(doc, map[string]string{"Gone.ip": "stale"})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"GET /x.client_ip has the name of a log field",
		"Gone.ip is exempt but the document has no such property",
		"Row.domain has the name of a log field",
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
	if len(got) != 2 {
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
	props := item["properties"].(map[string]any)
	if len(props) == 0 {
		t.Fatal("FeedbackItem has no properties, so the check proves nothing")
	}
	for name := range props {
		if name == "context" || name == "domain" || name == "reported_domain" {
			t.Errorf("FeedbackItem carries %q: the context of a report is the administrator's alone", name)
		}
	}
}
