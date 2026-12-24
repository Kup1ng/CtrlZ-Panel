package adminapi

import (
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/httpx"
)

// TestRangeOutcomeError is the whole mapping of 6.5 "Outcomes" as a pure function of (outcome text, cidr), with no database: the arms a
// request cannot reach over HTTP (`unsupported`, the function's own `not_found`, `invalid_batch`, an unknown text) are covered here, and a
// wrong arm anywhere in the table fails. An outcome the code does not know is a 500, never a quiet success or refusal.
func TestRangeOutcomeError(t *testing.T) {
	for _, tc := range []struct {
		outcome string
		cidr    string
		status  int // 0 means no error
		code    string
		fields  string
	}{
		{"active", "93.184.201.0/24", 0, "", ""},
		{"not_found", "93.184.201.0/24", 404, "not_found", ""},
		{"unsupported", "93.184.201.0/24", 422, "validation_failed", "cidr:unsupported_family"},
		{"invalid_address", "93.184.200.0/23", 422, "validation_failed", "cidr:out_of_range"},
		{"invalid_address", "93.184.201.9/32", 422, "validation_failed", "cidr:reserved_range"}, // width fine, so the block is the problem
		{"invalid_address", "10.9.0.0/24", 422, "validation_failed", "cidr:reserved_range"},
		{"node_address", "93.184.201.0/24", 409, "ip_unavailable", "cidr:node_address"},
		{"not_proven", "93.184.201.0/24", 409, "ip_not_proven", ""},
		{"unavailable", "93.184.201.0/24", 409, "ip_unavailable", ""},
		{"quota_exceeded", "93.184.201.0/24", 422, "validation_failed", "max_ip_claims:exceeded"},
		{"invalid_batch", "93.184.201.0/24", 500, "internal", ""},
		{"", "93.184.201.0/24", 500, "internal", ""},
		{"bogus", "93.184.201.0/24", 500, "internal", ""},
	} {
		name := tc.outcome + " " + tc.cidr
		err := rangeOutcomeError(tc.outcome, netip.MustParsePrefix(tc.cidr))
		if tc.status == 0 {
			if err != nil {
				t.Errorf("%s: %v, want no error", name, err)
			}
			continue
		}
		var he *httpx.Error
		if !errors.As(err, &he) {
			t.Errorf("%s: %v is not an API error", name, err)
			continue
		}
		var fields []string
		for _, f := range he.Fields {
			fields = append(fields, f.Name+":"+f.Code)
		}
		if he.Status != tc.status || he.Code != tc.code || strings.Join(fields, ",") != tc.fields {
			t.Errorf("%s: %d %s %v, want %d %s %q", name, he.Status, he.Code, fields, tc.status, tc.code, tc.fields)
		}
	}
}
