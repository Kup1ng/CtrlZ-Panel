package adminapi

import (
	"context"

	"github.com/Kup1ng/CtrlZ-Panel/internal/adminapi/gen"
	"github.com/Kup1ng/CtrlZ-Panel/internal/httpx"
)

// The P7 admin routes whose contract is in api/admin-openapi.yaml (package A0 of docs/specs/p7-admin-ops.md 15.1) and whose handlers are built
// by the packages named below. Until a package lands its handlers, a request that passes the whole pipeline (session, fresh window, step-up,
// schema) answers 503 service_unavailable, the answer this package already gives for a route whose backing piece is not wired. Nothing is read
// or written, so an unbuilt route cannot half work. A package that builds a route deletes its stub and its line of p7Pending in the same change.

// p7Pending maps the operationId of every unbuilt P7 route to the package that builds it. The tests that walk every operation of the
// document (the two-tenant harness) skip these ids, and TestP7PendingNamesOnlyStubs keeps the list equal to the stubs below, so a stub cannot
// outlive its package and an id cannot stay on the list after its handler is built.
func p7Pending() map[string]string {
	return map[string]string{
		"getTenant":              "B2",
		"suspendTenant":          "B2",
		"activateTenant":         "B2",
		"setEndpointHold":        "B2",
		"resetUser":              "B2",
		"logoutUser":             "B2",
		"deleteTenant":           "B2",
		"undeleteTenant":         "B2",
		"unlockProfile":          "B2",
		"listErasures":           "B2",
		"renewInvite":            "B2",
		"listIpClaims":           "B3",
		"approveIpClaim":         "B3",
		"unapproveIpClaim":       "B3",
		"liftIpClaim":            "B3",
		"suspendIpClaims":        "B3",
		"listPlans":              "B4",
		"createPlan":             "B4",
		"updatePlan":             "B4",
		"deletePlan":             "B4",
		"makeDefaultPlan":        "B4",
		"setTenantPlan":          "B4",
		"setTenantEntitlements":  "B4",
		"listAdminAnnouncements": "B5",
		"createAnnouncement":     "B5",
		"announcementReach":      "B5",
		"updateAnnouncement":     "B5",
		"cancelAnnouncement":     "B5",
		"getMaintenance":         "B5",
		"putMaintenance":         "B5",
		"listAdminFeedback":      "B5",
		"getAdminFeedback":       "B5",
		"setFeedbackStatus":      "B5",
		"replyFeedback":          "B5",
		"getOpsBackup":           "B6",
		"getOpsUpgrade":          "C3",
	}
}

// notBuilt is the answer of a stub.
func notBuilt() error { return httpx.Unavailable() }

// Package B2: users, erasure, invites and the removal of a profile lock (p7-admin-ops 5).

func (s *Server) GetTenant(_ context.Context, _ gen.GetTenantRequestObject) (gen.GetTenantResponseObject, error) {
	return nil, notBuilt()
}

func (s *Server) SuspendTenant(_ context.Context, _ gen.SuspendTenantRequestObject) (gen.SuspendTenantResponseObject, error) {
	return nil, notBuilt()
}

func (s *Server) ActivateTenant(_ context.Context, _ gen.ActivateTenantRequestObject) (gen.ActivateTenantResponseObject, error) {
	return nil, notBuilt()
}

func (s *Server) SetEndpointHold(_ context.Context, _ gen.SetEndpointHoldRequestObject) (gen.SetEndpointHoldResponseObject, error) {
	return nil, notBuilt()
}

func (s *Server) ResetUser(_ context.Context, _ gen.ResetUserRequestObject) (gen.ResetUserResponseObject, error) {
	return nil, notBuilt()
}

func (s *Server) LogoutUser(_ context.Context, _ gen.LogoutUserRequestObject) (gen.LogoutUserResponseObject, error) {
	return nil, notBuilt()
}

func (s *Server) DeleteTenant(_ context.Context, _ gen.DeleteTenantRequestObject) (gen.DeleteTenantResponseObject, error) {
	return nil, notBuilt()
}

func (s *Server) UndeleteTenant(_ context.Context, _ gen.UndeleteTenantRequestObject) (gen.UndeleteTenantResponseObject, error) {
	return nil, notBuilt()
}

func (s *Server) UnlockProfile(_ context.Context, _ gen.UnlockProfileRequestObject) (gen.UnlockProfileResponseObject, error) {
	return nil, notBuilt()
}

func (s *Server) ListErasures(_ context.Context, _ gen.ListErasuresRequestObject) (gen.ListErasuresResponseObject, error) {
	return nil, notBuilt()
}

func (s *Server) RenewInvite(_ context.Context, _ gen.RenewInviteRequestObject) (gen.RenewInviteResponseObject, error) {
	return nil, notBuilt()
}

// Package B3: IP claims (p7-admin-ops 6).

func (s *Server) ListIpClaims(_ context.Context, _ gen.ListIpClaimsRequestObject) (gen.ListIpClaimsResponseObject, error) {
	return nil, notBuilt()
}

func (s *Server) ApproveIpClaim(_ context.Context, _ gen.ApproveIpClaimRequestObject) (gen.ApproveIpClaimResponseObject, error) {
	return nil, notBuilt()
}

func (s *Server) UnapproveIpClaim(_ context.Context, _ gen.UnapproveIpClaimRequestObject) (gen.UnapproveIpClaimResponseObject, error) {
	return nil, notBuilt()
}

func (s *Server) LiftIpClaim(_ context.Context, _ gen.LiftIpClaimRequestObject) (gen.LiftIpClaimResponseObject, error) {
	return nil, notBuilt()
}

func (s *Server) SuspendIpClaims(_ context.Context, _ gen.SuspendIpClaimsRequestObject) (gen.SuspendIpClaimsResponseObject, error) {
	return nil, notBuilt()
}

// Package B4: plans and caps (p7-admin-ops 7).

func (s *Server) ListPlans(_ context.Context, _ gen.ListPlansRequestObject) (gen.ListPlansResponseObject, error) {
	return nil, notBuilt()
}

func (s *Server) CreatePlan(_ context.Context, _ gen.CreatePlanRequestObject) (gen.CreatePlanResponseObject, error) {
	return nil, notBuilt()
}

func (s *Server) UpdatePlan(_ context.Context, _ gen.UpdatePlanRequestObject) (gen.UpdatePlanResponseObject, error) {
	return nil, notBuilt()
}

func (s *Server) DeletePlan(_ context.Context, _ gen.DeletePlanRequestObject) (gen.DeletePlanResponseObject, error) {
	return nil, notBuilt()
}

func (s *Server) MakeDefaultPlan(_ context.Context, _ gen.MakeDefaultPlanRequestObject) (gen.MakeDefaultPlanResponseObject, error) {
	return nil, notBuilt()
}

func (s *Server) SetTenantPlan(_ context.Context, _ gen.SetTenantPlanRequestObject) (gen.SetTenantPlanResponseObject, error) {
	return nil, notBuilt()
}

func (s *Server) SetTenantEntitlements(_ context.Context, _ gen.SetTenantEntitlementsRequestObject) (gen.SetTenantEntitlementsResponseObject, error) {
	return nil, notBuilt()
}

// Package B5: announcements, maintenance and feedback (p7-admin-ops 8).

func (s *Server) ListAdminAnnouncements(_ context.Context, _ gen.ListAdminAnnouncementsRequestObject) (gen.ListAdminAnnouncementsResponseObject, error) {
	return nil, notBuilt()
}

func (s *Server) CreateAnnouncement(_ context.Context, _ gen.CreateAnnouncementRequestObject) (gen.CreateAnnouncementResponseObject, error) {
	return nil, notBuilt()
}

func (s *Server) AnnouncementReach(_ context.Context, _ gen.AnnouncementReachRequestObject) (gen.AnnouncementReachResponseObject, error) {
	return nil, notBuilt()
}

func (s *Server) UpdateAnnouncement(_ context.Context, _ gen.UpdateAnnouncementRequestObject) (gen.UpdateAnnouncementResponseObject, error) {
	return nil, notBuilt()
}

func (s *Server) CancelAnnouncement(_ context.Context, _ gen.CancelAnnouncementRequestObject) (gen.CancelAnnouncementResponseObject, error) {
	return nil, notBuilt()
}

func (s *Server) GetMaintenance(_ context.Context, _ gen.GetMaintenanceRequestObject) (gen.GetMaintenanceResponseObject, error) {
	return nil, notBuilt()
}

func (s *Server) PutMaintenance(_ context.Context, _ gen.PutMaintenanceRequestObject) (gen.PutMaintenanceResponseObject, error) {
	return nil, notBuilt()
}

func (s *Server) ListAdminFeedback(_ context.Context, _ gen.ListAdminFeedbackRequestObject) (gen.ListAdminFeedbackResponseObject, error) {
	return nil, notBuilt()
}

func (s *Server) GetAdminFeedback(_ context.Context, _ gen.GetAdminFeedbackRequestObject) (gen.GetAdminFeedbackResponseObject, error) {
	return nil, notBuilt()
}

func (s *Server) SetFeedbackStatus(_ context.Context, _ gen.SetFeedbackStatusRequestObject) (gen.SetFeedbackStatusResponseObject, error) {
	return nil, notBuilt()
}

func (s *Server) ReplyFeedback(_ context.Context, _ gen.ReplyFeedbackRequestObject) (gen.ReplyFeedbackResponseObject, error) {
	return nil, notBuilt()
}

// Package B6: the backup page (p7-admin-ops 9.11).

func (s *Server) GetOpsBackup(_ context.Context, _ gen.GetOpsBackupRequestObject) (gen.GetOpsBackupResponseObject, error) {
	return nil, notBuilt()
}

// Package C3: the upgrade page (p7-admin-ops 10.7).

func (s *Server) GetOpsUpgrade(_ context.Context, _ gen.GetOpsUpgradeRequestObject) (gen.GetOpsUpgradeResponseObject, error) {
	return nil, notBuilt()
}
