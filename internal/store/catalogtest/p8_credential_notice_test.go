package catalogtest_test

import (
	"fmt"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/testpg"
)

// Tests of migration 0213 (p1-auth 12.4, D167 item 7): what tenant_notice_sms queues for a notice of the password or the
// authenticator, how many times a day, and nothing at all while no gateway can send. They need Postgres 18 and run on GitHub
// Actions (D69). Each runs in one transaction, where now() does not move.

const (
	credNoticeA = "00000000-0000-7000-8000-0000000c0001"
	credNoticeB = "00000000-0000-7000-8000-0000000c0002"
)

// noticePlanted writes a notice of a tenant, ago before now. An empty id takes the column's default.
func noticePlanted(id, tenant, kind, ago string) string {
	if id == "" {
		return fmt.Sprintf(`INSERT INTO ctrlz.notifications (tenant_id, kind, severity, params, created_at)
			VALUES ('%s', '%s', 'info', '{}', now() - interval '%s')`, tenant, kind, ago)
	}
	return fmt.Sprintf(`INSERT INTO ctrlz.notifications (id, tenant_id, kind, severity, params, created_at)
		VALUES ('%s', '%s', '%s', 'info', '{}', now() - interval '%s')`, id, tenant, kind, ago)
}

// TestP8CredentialNoticeSMS: the three kinds share one template and go to the verified phone of the account, another tenant
// gets and causes nothing, the fourth of a kind in a day is not sent while another kind still is, and with no gateway that can
// send there is no row and the answer says so. Catches: a kind missing from the CASE, the constraint not knowing the key, the
// cap counted over all kinds together or over all time, the gateway predicate dropped or asking only for a row, and a tenant
// predicate lost.
func TestP8CredentialNoticeSMS(t *testing.T) {
	h := newHarness(t, testpg.Need(t, cluster))
	a, au := h.A.Tenant.String(), h.A.User.String()
	b, bu := h.B.Tenant.String(), h.B.User.String()
	verified := fmt.Sprintf(`UPDATE ctrlz.users SET phone_verified_at = now() WHERE id IN ('%s', '%s')`, au, bu)
	call := func(user, notice string) string {
		return fmt.Sprintf(`SELECT ctrlz_fn.tenant_notice_sms('%s', '%s', 3)`, user, notice)
	}
	sent := func(notice string) string {
		return `SELECT coalesce(string_agg(template_key || ':' || phone_e164, ','), 'none') FROM ctrlz.sms_outbox WHERE id = '` + notice + `'`
	}

	for _, kind := range []string{"password_changed", "totp_enabled", "totp_disabled"} {
		got, code := h.p5Then("tenant", &a, call(au, credNoticeA), sent(credNoticeA), verified, noticePlanted(credNoticeA, a, kind, "0 seconds"))
		wantVal(t, kind+" is told by SMS", got, code, "notice_credential:"+h.A.Phone, "")
	}

	// Two tenants: in A's context neither B's notice nor B's user can be named, and nothing is queued for either.
	for _, c := range []struct{ what, user, notice string }{
		{"B's notice to A's user", au, credNoticeB},
		{"A's notice to B's user", bu, credNoticeA},
		{"B's notice to B's user", bu, credNoticeB},
	} {
		got, code := h.p5Then("tenant", &a, call(c.user, c.notice), `SELECT count(*) FROM ctrlz.sms_outbox WHERE id IN ('`+credNoticeA+`', '`+credNoticeB+`')`,
			verified, noticePlanted(credNoticeA, a, "password_changed", "0 seconds"), noticePlanted(credNoticeB, b, "password_changed", "0 seconds"))
		wantVal(t, c.what, got, code, "0", "")
	}

	// The cap is for each kind: earlier notices of the same kind count, older ones and other kinds and tenants do not.
	earlier := func(tenant, kind, ago string, n int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = noticePlanted("", tenant, kind, ago)
		}
		return out
	}
	for _, c := range []struct {
		what    string
		earlier []string
		queued  string
	}{
		{"the third of the kind in a day", earlier(a, "totp_disabled", "1 hour", 2), "true"},
		{"the fourth of the kind in a day", earlier(a, "totp_disabled", "1 hour", 3), "false"},
		{"three of the kind a day ago and more", earlier(a, "totp_disabled", "25 hours", 3), "true"},
		{"three of another kind today", earlier(a, "password_changed", "1 hour", 3), "true"},
		{"three of the kind today in B", earlier(b, "totp_disabled", "1 hour", 3), "true"},
	} {
		arrange := append([]string{verified, noticePlanted(credNoticeA, a, "totp_disabled", "0 seconds")}, c.earlier...)
		got, code := h.p5Run("tenant", &a, arrange, call(au, credNoticeA))
		wantVal(t, c.what, got, code, c.queued, "")
	}

	// The gateway: a row that is routed and can send. The product is meant to run without one (D167 item 16).
	for _, c := range []struct {
		what    string
		arrange []string
		want    string
	}{
		{"no gateway is routed", []string{`UPDATE ctrlz.sms_gateways SET role = 'disabled'`}, "none"},
		{"the routed gateway has no credentials", []string{`UPDATE ctrlz.sms_gateways SET role = 'disabled'`,
			`INSERT INTO ctrlz.sms_gateways (provider, role) VALUES ('sms_ir', 'primary') ON CONFLICT (provider) DO UPDATE SET role = 'primary', credentials_ct = NULL`}, "none"},
		{"only a fallback that can send", []string{`UPDATE ctrlz.sms_gateways SET role = 'disabled'`,
			`UPDATE ctrlz.sms_gateways SET role = 'fallback' WHERE provider = 'noop'`}, "notice_credential:" + h.A.Phone},
	} {
		arrange := append([]string{verified, noticePlanted(credNoticeA, a, "password_changed", "0 seconds")}, c.arrange...)
		got, code := h.p5Then("tenant", &a, call(au, credNoticeA), sent(credNoticeA), arrange...)
		wantVal(t, c.what, got, code, c.want, "")
	}
}

// TestP8AdminActWithNoGatewayIsCritical: an administrator's act on an account reads "warning" only when an SMS went (p7-admin-ops
// 5.3). With no gateway nothing is sent, so it reads "critical" and every other administrator looks. Catches: a row queued that
// nobody sends, which made the function answer true.
func TestP8AdminActWithNoGatewayIsCritical(t *testing.T) {
	h := newHarness(t, testpg.Need(t, cluster))
	b, bu := h.B.Tenant.String(), h.B.User.String()
	verified := fmt.Sprintf(`UPDATE ctrlz.users SET phone_verified_at = now() WHERE id = '%s'`, bu)
	totp := fmt.Sprintf(`UPDATE ctrlz.users SET totp_secret_ct = '\x01'::bytea, totp_enabled_at = now() WHERE id = '%s'`, bu)
	got, code := h.p5Then("admin", &b, fmt.Sprintf(`SELECT outcome FROM ctrlz_fn.admin_user_reset('%s', 'totp', NULL)`, bu),
		`SELECT (SELECT count(*) FROM ctrlz.sms_outbox WHERE kind = 'notice' AND template_key = 'notice_admin_reset')::text || '/' ||
			(SELECT severity FROM ctrlz.alerts WHERE kind = 'user_reset_by_admin')`, verified, totp, `UPDATE ctrlz.sms_gateways SET role = 'disabled'`)
	wantVal(t, "a TOTP reset with no gateway", got, code, "0/critical", "")
}

// TestP8AnUndoneDeletionIsTold (p7-admin-ops 5.11): the owner of a deleted account has no session left, so taking a deletion back
// writes a security notice, texts the proved number when a gateway can send, and, when the deletion was the user's own, alerts
// every administrator. Another tenant gets none of the three. Catches: the SMS call or the CASE entry left out, a critical notice
// written as a warning, the alert raised for an administrator's own deletion or not raised for the user's, and a tenant predicate
// lost in the choice of the number.
func TestP8AnUndoneDeletionIsTold(t *testing.T) {
	h := newHarness(t, testpg.Need(t, cluster))
	a, b := h.A.Tenant.String(), h.B.Tenant.String()
	verified := fmt.Sprintf(`UPDATE ctrlz.users SET phone_verified_at = now() WHERE id IN ('%s', '%s')`, h.A.User, h.B.User)
	told := fmt.Sprintf(`SELECT
		(SELECT coalesce(string_agg(severity, ','), 'none') FROM ctrlz.notifications WHERE tenant_id = '%[1]s' AND kind = 'account_undeleted') || '/' ||
		(SELECT coalesce(string_agg(template_key || ':' || phone_e164, ','), 'none') FROM ctrlz.sms_outbox WHERE kind = 'notice') || '/' ||
		(SELECT coalesce(string_agg(severity || ':' || (params ->> 'sms'), ','), 'none') FROM ctrlz.alerts WHERE kind = 'user_account_undeleted') || '/' ||
		(SELECT count(*) FROM ctrlz.notifications WHERE tenant_id = '%[2]s' AND kind = 'account_undeleted')::text`, b, a)
	for _, c := range []struct {
		what    string
		by      string
		arrange []string
		want    string
	}{
		{"the user's own deletion", "user", nil, "critical/notice_admin_reset:" + h.B.Phone + "/critical:true/0"},
		{"an administrator's deletion", "admin", nil, "critical/notice_admin_reset:" + h.B.Phone + "/none/0"},
		{"the user's own with no gateway", "user", []string{`UPDATE ctrlz.sms_gateways SET role = 'disabled'`}, "critical/none/critical:false/0"},
	} {
		arrange := append(deletedAgo(b, "1 hour"), verified, `UPDATE ctrlz.account_erasures SET requested_by = '`+c.by+`' WHERE tenant_id = '`+b+`'`)
		got, code := h.p5Then("admin", &b, `SELECT ctrlz_fn.admin_undo_delete()`, told, append(arrange, c.arrange...)...)
		wantVal(t, c.what, got, code, c.want, "")
	}
}
