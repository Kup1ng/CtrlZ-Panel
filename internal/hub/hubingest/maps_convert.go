package hubingest

import (
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

func convertMaps(at time.Time, r store.HubIngestMapsRows) *Maps {
	tenants := make(map[uuid.UUID]TenantInfo, len(r.Tenants))
	for _, t := range r.Tenants {
		tenants[t.ID] = TenantInfo{Status: t.Status, RawRetentionDay: t.RawRetentionDays, AggMonths: t.AggregateRetentionMons,
			LogRowsPerDay: uint32(max(t.LogRowsPerDay, 0))}
	}
	nodes := make(map[uuid.UUID]string, len(r.Nodes))
	for _, n := range r.Nodes {
		nodes[n.ID] = n.Status
	}
	floors := make([]Floor, 0, len(r.Floors))
	for _, f := range r.Floors {
		floors = append(floors, Floor{Tenant: f.Tenant, Endpoint: f.Endpoint, Scope: f.Scope, ClearedAt: f.ClearedAt})
	}
	return NewMaps(at, r.Endpoints, tenants, nodes, floors)
}
