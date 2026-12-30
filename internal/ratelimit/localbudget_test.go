package ratelimit_test

import (
	"context"
	"testing"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/ratelimit"
)

// The press budgets of a claim link (P3 7.5 step 7): 20 an hour for one Endpoint and 60 an hour for one tenant, each keyed on its own id
// so another Endpoint or tenant is not charged.
func TestClaimLinkBudgets(t *testing.T) {
	ctx := context.Background()
	ep, err := ratelimit.NewLocalBudget(ratelimit.Tenant, ratelimit.ClaimLinkEndpoint)
	if err != nil {
		t.Fatal(err)
	}
	tn, err := ratelimit.NewLocalBudget(ratelimit.Tenant, ratelimit.ClaimLinkTenant)
	if err != nil {
		t.Fatal(err)
	}
	a, b := uuid.New(), uuid.New()
	for i := 0; i < 20; i++ {
		if ok, _ := ep.AllowKey(ctx, a.String()); !ok {
			t.Fatalf("press %d of one Endpoint refused", i+1)
		}
	}
	if ok, _ := ep.AllowKey(ctx, a.String()); ok {
		t.Error("the 21st press of one Endpoint in an hour is allowed")
	}
	if ok, _ := ep.AllowKey(ctx, b.String()); !ok {
		t.Error("another Endpoint was charged")
	}
	for i := 0; i < 60; i++ {
		if ok, _ := tn.Allow(ctx, a); !ok {
			t.Fatalf("press %d of one tenant refused", i+1)
		}
	}
	if ok, _ := tn.Allow(ctx, a); ok {
		t.Error("the 61st press of one tenant in an hour is allowed")
	}
	if ok, _ := tn.Allow(ctx, b); !ok {
		t.Error("another tenant was charged")
	}
}
