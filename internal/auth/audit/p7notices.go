package audit

import "github.com/google/uuid"

// The admin events of the announcement, maintenance and feedback routes (p7-admin-ops 8, package B5). They sit in a file of their own beside
// p6catalog.go so that P7 adds events without touching the lists of the earlier phases. A row names ids, closed words and switches, never a
// title, a body, a text of the banner or a reply: those are free text, they are in their own rows, and an audit row holds none (13.3).

// AnnouncementAudience is who an announcement is for (announcements.audience).
type AnnouncementAudience string

// The audiences.
const (
	AudienceAll    AnnouncementAudience = "all"
	AudiencePlan   AnnouncementAudience = "plan"
	AudienceTenant AnnouncementAudience = "tenant"
)

// ParseAnnouncementAudience is the one way a text becomes an AnnouncementAudience; ok is false for anything that is not a member.
func ParseAnnouncementAudience(s string) (AnnouncementAudience, bool) {
	a := AnnouncementAudience(s)
	return a, a.Valid()
}

// Valid reports membership.
func (a AnnouncementAudience) Valid() bool {
	return a == AudienceAll || a == AudiencePlan || a == AudienceTenant
}

// AnnouncementSeverity is how loud an announcement is (announcements.severity).
type AnnouncementSeverity string

// The severities.
const (
	SeverityInfo    AnnouncementSeverity = "info"
	SeverityWarning AnnouncementSeverity = "warning"
)

// ParseAnnouncementSeverity is the one way a text becomes an AnnouncementSeverity; ok is false for anything that is not a member.
func ParseAnnouncementSeverity(s string) (AnnouncementSeverity, bool) {
	v := AnnouncementSeverity(s)
	return v, v.Valid()
}

// Valid reports membership.
func (v AnnouncementSeverity) Valid() bool { return v == SeverityInfo || v == SeverityWarning }

type (
	// AnnouncementCreate records a new announcement: who it is for, how loud it is and whether it also shows in the banner stack. The texts and
	// the plan or tenant it names are in the announcement row, which the admin reads on the page.
	AnnouncementCreate struct {
		Announcement uuid.UUID            `json:"-"`
		Audience     AnnouncementAudience `json:"audience"`
		Severity     AnnouncementSeverity `json:"severity"`
		Banner       bool                 `json:"banner"`
	}
	// AnnouncementUpdate records a change of one. Started says whether tenants could already see it, which is the case the rule of 8.1 narrows
	// (only the texts and the end change).
	AnnouncementUpdate struct {
		Announcement uuid.UUID `json:"-"`
		Started      bool      `json:"started"`
	}
	// AnnouncementCancel records the end of an announcement by the admin.
	AnnouncementCancel struct {
		Announcement uuid.UUID `json:"-"`
	}
	// MaintenanceChange records a save of the analytics maintenance banner: the switch before and after. The texts and the end are in the
	// settings row.
	MaintenanceChange struct {
		FromAnalytics bool `json:"from_analytics"`
		ToAnalytics   bool `json:"to_analytics"`
	}
	// FeedbackStatus records a move of a feedback item between states. The ids are all it names (8.2): the item is the target and its tenant a
	// param, because an item id is unique only inside its tenant.
	FeedbackStatus struct {
		Feedback uuid.UUID `json:"-"`
		Tenant   uuid.UUID `json:"tenant_id"`
	}
	// FeedbackReply records the answer to a feedback item, with the same two ids and no text.
	FeedbackReply struct {
		Feedback uuid.UUID `json:"-"`
		Tenant   uuid.UUID `json:"tenant_id"`
	}
)

func (AnnouncementCreate) Action() string { return "announcement.create" }
func (AnnouncementUpdate) Action() string { return "announcement.update" }
func (AnnouncementCancel) Action() string { return "announcement.cancel" }
func (MaintenanceChange) Action() string  { return "settings.maintenance" }
func (FeedbackStatus) Action() string     { return "feedback.status" }
func (FeedbackReply) Action() string      { return "feedback.reply" }

func (e AnnouncementCreate) Target() string { return idTarget("announcement", e.Announcement) }
func (e AnnouncementUpdate) Target() string { return idTarget("announcement", e.Announcement) }
func (e AnnouncementCancel) Target() string { return idTarget("announcement", e.Announcement) }
func (MaintenanceChange) Target() string    { return "maintenance_settings" }
func (e FeedbackStatus) Target() string     { return idTarget("feedback", e.Feedback) }
func (e FeedbackReply) Target() string      { return idTarget("feedback", e.Feedback) }

func (AnnouncementCreate) adminEvent() {}
func (AnnouncementUpdate) adminEvent() {}
func (AnnouncementCancel) adminEvent() {}
func (MaintenanceChange) adminEvent()  {}
func (FeedbackStatus) adminEvent()     {}
func (FeedbackReply) adminEvent()      {}
