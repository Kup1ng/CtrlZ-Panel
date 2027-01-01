package vmlab

// The judge of `firstcat` over made evidence: a night that kept every promise is green, and each promise broken in one way is
// red with the sentence that names it. A judge that no broken run can turn red would pass the night by saying nothing.

import (
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The moments of the made run, in seconds. One clock stands for the client's and the panel's.
const (
	fcTestImport  = 2000
	fcTestNode2On = 2060 // the fallback takes the catalogue
	fcTestNode1On = 2140 // and the primary 80 s later
	fcTestAdded   = 5100
	fcTestEnd     = 6000
	fcTestStep    = 5 // between two questions of a made stream, inside the longest silence the judge allows
)

// fcTestState is what the made node answers at t.
func fcTestState(t int, node string) string {
	switch {
	case t >= fcTestAdded:
		return "added"
	case node == "node2" && (t >= 3305 && t < 4310 || t >= 4405 && t < 4430):
		return "before" // set aside, and with damaged tables
	case node == "node2" && t >= fcTestNode2On, node == "node1" && t >= fcTestNode1On:
		return "after"
	}
	return "before"
}

// fcTestSilent says whether the made node answers nothing at t: the restarts the run makes itself.
func fcTestSilent(t int, node string) bool {
	in := func(a, b int) bool { return t >= a && t < b }
	if node == "node1" {
		return in(3020, 3025)
	}
	return in(3000, 3005) || in(3100, 3180) || in(3300, 3305) || in(4400, 4405)
}

// fcTestDNS is the client's series. mod may change the answer of one question, or drop it with the rcode "drop".
func fcTestDNS(mod func(t int, node, proto, kind string) (string, string)) string {
	var b strings.Builder
	for t := 1000; t <= fcTestEnd; t += fcTestStep {
		for _, node := range adoptNodeNames {
			for _, proto := range adoptProtos {
				for _, kind := range fcKinds {
					rcode, answer := "NOERROR", fcValue(fcTestState(t, node), kind)
					if fcTestSilent(t, node) {
						rcode, answer = "FAIL", "-"
					}
					if mod != nil {
						if r, a := mod(t, node, proto, kind); r != "" {
							rcode, answer = r, a
						}
					}
					if rcode != "drop" {
						fmt.Fprintf(&b, "%d.250\t%s\t%s\t%s\tq%d.%s.%s\t%s\t%s\n", t, node, proto, kind, t, kind, fcSuffix, rcode, answer)
					}
				}
			}
		}
	}
	return b.String()
}

// fcTestAt is what fc_state writes: the state `when` of a case with version cur on both nodes, answering as state says.
func fcTestAt(when, cur, state, tables, worker string) string {
	k := when + "_"
	var b strings.Builder
	b.WriteString(k + "current=" + cur + "\n" + k + "failed=0\n" + k + "held=0\n" + k + "inbox_files=0\n" + k + "worker=" + worker + "\n" +
		k + "hold_rights=0\n" + k + "hold_classes=6\n" + k + "hold_classes_on=0\n" + k + "hold_inbox=root:65532 750\n")
	for _, n := range adoptNodeNames {
		b.WriteString(k + n + "_version=" + cur + "\n" + k + n + "_applied=11\n" + k + n + "_withdrawn=f\n" + k + n + "_tables=" + tables + "\n" +
			k + n + "_answers=" + fcAnswers(state) + "\n")
	}
	return b.String()
}

func fcTestSame(cur, state, tables, worker string) string {
	return fcTestAt("start", cur, state, tables, worker) + fcTestAt("end", cur, state, tables, worker)
}

func fcTestNames(node1, node2 string) string {
	var b strings.Builder
	for _, n := range []struct{ host, state string }{{"10.77.0.11", node1}, {"10.77.0.12", node2}} {
		for _, k := range fcKinds {
			fmt.Fprintf(&b, "%s %s [%s ]\n", n.host, fcName(k), fcValue(n.state, k))
		}
	}
	return b.String()
}

func fcTestSee(label, answer string) string {
	var b strings.Builder
	for i, n := range adoptNodeNames {
		fmt.Fprintf(&b, "%s\t%s\t1\tNOERROR\t%s\t1\t-\t-\t0\n", label, n, answer)
		fmt.Fprintf(&b, "%s\t%s\t1\tNOERROR\t10.77.0.21%d\t0\t443\tclosed\t4\n", label, n, i+1)
	}
	return b.String()
}

func fcTestPolicy(before1, before2 string) string {
	return "node1\tbefore\tNOERROR\t" + before1 + "\t0\nnode2\tbefore\tNOERROR\t" + before2 + "\t0\n" +
		"node1\tafter\tNOERROR\t0.0.0.0\t3\nnode2\tafter\tNOERROR\t0.0.0.0\t4\n"
}

func fcTestSHA(c string) string { return strings.Repeat(c, 64) }

// fcTestKeyID is the made key id of the release's offline catalogue key.
var fcTestKeyID = strings.Repeat("0a", 16)

// fcTestRows are the panel's rows of both nodes at t: node2 names node2Version ("-" for none), both are advertised.
func fcTestRows(t int, node2Version string) string {
	return fmt.Sprintf("%d|node1|1|%d|12|f\n%d|node2|%s|%d|12|f\n", t, t-1, t, node2Version, t-1)
}

// fcTestEvidence is every file the verdict reads, of a night that kept every promise.
func fcTestEvidence() map[string]string {
	const (
		a, b, c = "0 2026-01-01T00:00:00Z", "0 2026-01-01T00:50:00Z", "0 2026-01-01T00:52:00Z"
		site    = adoptAllowed
		probe   = "node1 asked=900 lost=0\nnode2 asked=900 lost=0\n"
		watch   = "1|active|f|1|12|4\n2|active|f|1|12|9\ncatalog_filter_unavailable|warning|31\n1|current\n"
	)
	held, first, second, bad := fcTestSHA("a"), fcTestSHA("b"), fcTestSHA("c"), fcTestSHA("d")
	wrongKey, expired := fcTestSHA("e"), fcTestSHA("f")
	imported := func(sha string) string { return "imported: in the inbox as " + sha + ".ctrlz\n" }
	refusal := func(sha, code string) string {
		return `{"level":"WARN","msg":"bundle refused","sha256":"` + sha + `","code":"` + code + `"}` + "\n"
	}
	e := map[string]string{}
	facts := func(name string, from int, text string) {
		e["adopt/"+name+"/facts.txt"] = fmt.Sprintf("from=%d\n", from) + text
	}

	facts("xray", 500, "xray_import=active\n")
	facts("node-release", 600, "version=7\nnode1_was=5\nnode2_was=5\nnode2_bundle=7 ok\nnode2_upgrade_exit=0\nnode2_runs=7\n"+
		"node1_bundle=7 ok\nnode1_upgrade_exit=0\nnode1_runs=7\n")
	facts("profile", 900, "service=probe-service\nclaim=holds\n")
	e["adopt/profile/policy.tsv"] = fcTestPolicy(site, site)
	facts("hold", 1000, "start_hold_rights=9\nstart_hold_classes=6\nend_hold_rights=0\nend_hold_classes=6\nend_hold_classes_on=0\n"+
		"end_hold_inbox=root:65532 750\n")
	facts("convert", 1100, "drift_exit=9\ndrift_sha256="+fcTestSHA("9")+"\nprepare_exit=0\nstart_exit=0\nstatus_exit=0\n"+
		fcTestAt("end", "-", "before", "none", a)+"sha_held="+held+"\nsha_first="+first+"\nsha_second="+second+"\nsha_buildfail="+bad+
		"\nsha_wrong-key="+wrongKey+"\nsha_expired="+expired+"\ncatalog_keyid="+fcTestKeyID+"\ncatalog_key_listed=1\n")
	e["adopt/convert/drift.out"] = "rights a clean database gives and the live one lacks (role | object | column | right):\n  " +
		strings.Join(fcHoldDrift, "\n  ") + "\ndrift sha256: " + fcTestSHA("9") + "\nrefused: drift_unaccepted\n"
	facts("backup", 1200, "backup_exit=0\n")
	e["adopt/backup/backup.txt"] = "base base-20261231T010000-1.zst.age, 1048576 bytes, timeline 1, 0/2000028 to 0/2000100\n"

	facts("day-reading", 1300, "rows=50|seed|seed\nstop_none=0|1|0\nstop_one=0|1|1\nstop_both=0|1|2\nstop_saved_configured=1|1|2\n"+
		"stop_saved=1|1|0\nstop_back=0|1|0\nday_exit=0\n"+fcTestSame("-", "before", "none", a))
	e["adopt/day-reading/day.txt"] = "service|block|-|1|1\ndefault|redirect|ip|1|1\nfilter|government|-|1|1\n"
	e["adopt/day-reading/see.tsv"] = fcTestSee("day", site)

	facts("held-inbox", 1400, "refusals_wrong-key=8\nrefusals_expired=0\nupdate_failed=0\ninbox-aside_exit=0\ninbox_moved=3\nimport-closed_exit=1\n"+fcTestSame("-", "before", "none", a))
	e["adopt/held-inbox/refusals-wrong-key.log"] = refusal(wrongKey, "signature") + refusal(wrongKey, "signature")
	e["adopt/held-inbox/inbox.txt"] = "-rw-r--r-- 1 root root 0 " + fcPlantedListed + "\n-rw-r--r-- 1 root root 9 " + wrongKey +
		".ctrlz\n-rw-r--r-- 1 root root 9 " + expired + ".ctrlz\n"
	e["adopt/held-inbox/inbox-files.txt"] = "UNKNOWN " + wrongKey + ".ctrlz\nUNKNOWN " + expired + ".ctrlz\nUNKNOWN " + fcPlantedShown + "\n"
	e["adopt/held-inbox/import-closed.txt"] = "ctrlz-host bundle import: the inbox is not owned by 65532 with mode 0700: nothing was copied\n"

	facts("refused", 1500, "verify-wrong-key_exit=1\nimport-wrong-key_exit=1\nverify-expired_exit=1\nimport-expired_exit=1\n"+
		"inbox_after=0\nbundles_exit=0\nbundle_rows=0\n"+fcTestSame("-", "before", "none", a))
	for _, verb := range []string{"verify", "import"} {
		e["adopt/refused/"+verb+"-wrong-key.txt"] = "ctrlz-host bundle " + verb + ": the signature, the dates or the version do not pass\n"
		e["adopt/refused/"+verb+"-expired.txt"] = "ctrlz-host bundle " + verb + ": the bundle has expired\n"
	}
	e["adopt/refused/refusals-wrong-key.log"] = refusal(wrongKey, "signature")
	e["adopt/refused/refusals-expired.log"] = refusal(expired, "not_fresh")

	facts("held-base", 1600, "import-held_exit=0\nheld_revision=0f0e\n"+fcTestAt("start", "-", "before", "none", a)+
		strings.Replace(fcTestAt("end", "-", "before", "none", a), "end_held=0", "end_held=1", 1))
	e["adopt/held-base/import-held.txt"] = imported(held)
	e["adopt/held-base/after.txt"] = "services|100|staged|\nbase|held|{wire}\ncompiler|warning|1\n"

	facts("night", 1900, "verify_exit=0\nbackup_exit=0\nstop_before=0|1|0\ndisk_free=40000000000 40000000000 \n"+
		"memory_free=4000000000\nnode1_disk_free=8000000000\nnode1_dns_memory_before=50000000\nnode2_disk_free=8000000000\n"+
		"node2_dns_memory_before=50000000\nsecond_rows=0\ninbox_before_open=0\nimport_at=2000\nimport_exit=0\ncurrent=1\ncurrent_at=2040\nnodes_at=2180\n"+
		"node_gap_s=80\nbuild_s=20\nworker_memory_peak=130000000\ndisk_free_after=39900000000 39900000000 \nhealth_exit=0\n"+
		"node1_dns_memory_after=60000000\nnode2_dns_memory_after=60000000\ninbox_after_close=0\n"+
		fcTestAt("start", "-", "before", "none", a)+fcTestAt("end", "1", "after", "t1", a))
	e["adopt/night/verify.txt"] = first + "  /root/firstcat-night/services-101.ctrlz\nkind:      services\nversion:   101\nsigned by: " + fcTestKeyID + "\n"
	e["adopt/night/bundles-before.txt"] = "node|7|active|\nservices|100|staged|\n"
	e["adopt/night/bundles-after.txt"] = "node|7|active|\nservices|100|staged|\nservices|101|active|\n"
	e["adopt/night/bundles-end.txt"] = e["adopt/night/bundles-after.txt"]
	e["adopt/night/before.txt"] = "1|active|f||10|5\n2|active|f||10|7\ncompiler|warning|1\ncatalog_missing\nservices|100|staged|\n"
	e["adopt/night/names-before.txt"] = fcTestNames("before", "before")
	e["adopt/night/doctor-open.txt"] = "ok   service directories    bundles and inbox owned by 65532\nok   services               11 services\n"
	e["adopt/night/import.txt"] = imported(first)
	e["adopt/night/rollout.tsv"] = "2065|node1|-|2064|10|f\n2065|node2|1|2064|11|f\n2150|node1|1|2149|11|f\n2150|node2|1|2149|11|f\n"
	e["adopt/night/after-import.txt"] = "services|100|staged|\nservices|101|active|\n" +
		"base|accepted|\nown/government|accepted|\n1|current\n"
	e["adopt/night/names-after.txt"] = fcTestNames("after", "after")
	e["adopt/night/watch-1.txt"] = watch + fcTestNames("after", "after")
	e["adopt/night/watch-2.txt"] = watch + fcTestNames("after", "after")
	e["adopt/night/probe.txt"] = probe
	e["adopt/night/doctor.txt"] = "FAIL service directories    inbox is not 65532\nok   services               11 services\n"

	facts("location", 2900, "stop_saved=1|1|0\n"+fcTestSame("1", "after", "t1", a))
	e["adopt/location/see.tsv"] = fcTestSee("without", site) + fcTestSee("off", fcRedirect)

	const away = "away_hub_before=open\naway_running=0\naway_hub=closed\n"
	facts("restart-dns", 2990, away+"away_at=2995\nnode2_restart_at=3000\nnode2_back_at=3010\nnode1_restart_at=3020\nnode1_back_at=3030\n"+
		fcTestAt("start", "1", "after", "t1", a)+fcTestAt("end", "1", "after", "t1", b))
	facts("restart-node", 3090, away+"away_at=3095\nnode2_restart_at=3100\nnode2_back_at=3185\n"+
		fcTestAt("start", "1", "after", "t1", b)+fcTestAt("end", "1", "after", "t1", c))
	e["adopt/restart-dns/names.txt"] = fcTestNames("after", "after")
	e["adopt/restart-node/names.txt"] = fcTestNames("after", "after")

	before := fcAnswers("before")
	facts("aside", 3290, "aside_at=3300\naside_back_at=3310\nsample_1_answers="+before+"\nsample_2_answers="+before+
		"\nsample_3_answers="+before+"\nafter_rule_answers="+before+"\nend_at=4300\nback_at=4320\npanel_named_s=12\n"+
		fcTestSame("1", "after", "t1", c))
	e["adopt/aside/names-aside.txt"] = fcTestNames("after", "before")
	e["adopt/aside/names-back.txt"] = fcTestNames("after", "after")
	e["adopt/aside/policy.tsv"] = fcTestPolicy(fcRedirect, site)
	// Read before the aside, while the row still lags, three times while aside, and on the way back.
	e["adopt/aside/rollout.tsv"] = fcTestRows(3299, "1") + fcTestRows(3320, "1") + fcTestRows(3600, "-") + fcTestRows(3900, "-") +
		fcTestRows(4200, "-") + fcTestRows(4330, "1")
	facts("aside-damaged", 4390, "damaged_files=38\ndamaged_at=4400\ndamaged_answers="+before+"\naside_answers="+before+"\nback_at=4450\n"+
		"panel_named_s=8\n"+fcTestSame("1", "after", "t1", c))

	facts("second-base", 4500, "cut_at=4501\nimport-second_exit=0\nheld_revision=1f1e\ncut_dropped=yes\nrequest_state=done\nrequest_error=-\n"+
		"new_version=2\nsecond_rows=1000\nnode1_cut_answers="+fcAnswers("after")+"\nnode1_cut_tables=t1\nhealed_at=4600\nnode1_caught_up_at=4700\n"+
		fcTestAt("start", "1", "after", "t1", c)+fcTestAt("end", "2", "after", "t2", c))
	e["adopt/second-base/import-second.txt"] = imported(second)
	e["adopt/second-base/names.txt"] = fcTestNames("after", "after")
	facts("restore", 4800, "request_state=done\nrequest_error=-\nnew_version=3\nsecond_rows=0\n"+
		fcTestAt("start", "2", "after", "t2", c)+fcTestAt("end", "3", "after", "t3", c))
	e["adopt/restore/names.txt"] = fcTestNames("after", "after")
	facts("add-name", 5000, "rebuild_code=202\nrebuild_request=2f2e\nnew_version=4\n"+
		fcTestAt("start", "3", "after", "t3", c)+fcTestAt("end", "4", "added", "t4", c))
	e["adopt/add-name/names.txt"] = fcTestNames("added", "added")
	facts("build-fails", 5300, fcTestAt("start", "4", "added", "t4", c)+"import-buildfail_exit=0\nheld_revision=3f3e\nfailed_before=0\n"+
		"request_state=failed\nrequest_error=import_failed\nfailed_after=1\nbuild_failed_alerts=1\n"+
		strings.Replace(fcTestAt("refused", "4", "added", "t4", c), "refused_failed=0", "refused_failed=1", 1)+
		"request_state=done\nrequest_error=-\nnew_version=5\nbuild_failed_alerts_after=0\n"+fcTestAt("end", "5", "added", "t5", c))
	e["adopt/build-fails/import-buildfail.txt"] = imported(bad)
	e["adopt/build-fails/alerts.txt"] = "catalog_build_failed|critical|1\ncatalog_filter_unavailable|warning|31\n"

	facts("numbers", fcTestEnd, "current=5\nbuild_s=18\nnight_build_s=20\nnight_node_gap_s=80\nnight_worker_memory_peak=130000000\n"+
		"night_node1_dns_memory_before=50000000\nnight_node2_dns_memory_before=50000000\nnight_node1_dns_memory_after=60000000\n"+
		"night_node2_dns_memory_after=60000000\nworker_memory_peak=140000000\nnode1_dns_memory=70000000\nnode1_catalog_bytes=2600000\n"+
		"node2_dns_memory=70000000\nnode2_catalog_bytes=2600000\npanel_ctrlz_bytes=900000000\npanel_free_bytes=39000000000\nalerts_exit=0\n")
	e["adopt/numbers/alerts.txt"] = "backup_no_offsite|warning|1\ncatalog_filter_unavailable|warning|31\ncatalog_restored|critical|1\ncompiler|warning|1\n" +
		"zone_ca_reissued|warning|1\ncatalog_missing\n"
	e["adopt/run/dns.tsv"] = fcTestDNS(nil)
	return e
}

// fcTestJudge writes the evidence to a directory and judges it as judgeRun does the scenario's own part.
func fcTestJudge(t *testing.T, evidence map[string]string) ([]string, *labDir) {
	t.Helper()
	dir := t.TempDir()
	for name, text := range evidence {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	d := &labDir{root: dir}
	out := judgeFirstCat(&labRun{d: d, m: nfTestMeta})
	return append(out, d.p...), d
}

// A night that kept every promise is green, and the verdict reads exactly the files the registration requires: a file read and
// not required could be left out unseen, and one required and not read is evidence of nothing.
//
// Mutations: a bound tightened past what a healthy night does, a fact the judge wants that no step writes in that shape, and a
// file added to the judge and not to fcWords (or the other way round).
func TestFirstCatJudgePassesAGoodNight(t *testing.T) {
	e := fcTestEvidence()
	got, d := fcTestJudge(t, e)
	if len(got) != 0 {
		t.Fatalf("a night that kept every promise was refused:\n%s", strings.Join(got, "\n"))
	}
	var listed []string
	for _, f := range scenarios["firstcat"].Files {
		listed = append(listed, f.Path)
	}
	slices.Sort(listed)
	if read := sortedKeys(d.reads); !slices.Equal(listed, read) {
		t.Errorf("required %v\nread %v", listed, read)
	}
	if made := sortedKeys(e); !slices.Equal(listed, made) {
		t.Errorf("required %v\nthe stand-in makes %v", listed, made)
	}
}

// Each judge can fail: one broken promise, the sentence that names it.
//
// Mutations: any check of a case removed, its bound widened, or its fact read from another state.
func TestFirstCatJudgeTurnsRedForEachBrokenPromise(t *testing.T) {
	good := fcTestEvidence()
	facts := func(c string) string { return "adopt/" + c + "/facts.txt" }
	for _, tc := range []struct{ name, file, old, new, want string }{
		{"a fact not written", facts("night"), "stop_before=0|1|0\n", "", "night: the fact stop_before was not written"},
		{"a state not written", facts("aside"), "end_node2_answers=", "lost=", "aside: the fact end_node2_answers was not written"},
		{"xray refused", facts("xray"), "xray_import=active", "xray_import=refused", "xray: the old panel did not take"},
		{"a node not upgraded", facts("node-release"), "node2_runs=7", "node2_runs=5", "node-release: node2_runs is"},
		{"a rule not taken", "adopt/profile/policy.tsv", "node1\tafter\tNOERROR\t0.0.0.0", "node1\tafter\tNOERROR\t11.78.0.1", "profile: node1 did not take"},
		{"a hold that took nothing", facts("hold"), "start_hold_rights=9", "start_hold_rights=0", "hold: start_hold_rights"},
		{"prepare took the drift unasked", facts("convert"), "drift_exit=9", "drift_exit=0", "convert: drift_exit"},
		{"a right more than the hold", "adopt/convert/drift.out", "\ndrift sha256:", "\n  ctrlz_worker | TABLE ctrlz.tenants | - | SELECT\ndrift sha256:", "convert: drift.out lists"},
		{"a right the hold did not take", "adopt/convert/drift.out", "\n  ctrlz_admin | TABLE ctrlz.update_status | enabled | UPDATE", "", "convert: drift.out lists"},
		{"no key id", facts("convert"), "catalog_keyid=" + fcTestKeyID, "catalog_keyid=-", "convert: catalog_keyid is"},
		{"a panel that lost its list of signers", facts("convert"), "catalog_key_listed=1", "catalog_key_listed=0", "convert: catalog_key_listed"},
		{"signed by another key", "adopt/night/verify.txt", "signed by: " + fcTestKeyID, "signed by: " + strings.Repeat("0b", 16), "verify.txt does not say that the offline catalogue key"},
		{"signed by no key", "adopt/night/verify.txt", "signed by: " + fcTestKeyID, "signed by: ", "verify.txt does not say that the offline catalogue key"},
		{"a second signer", "adopt/night/verify.txt", "signed by: " + fcTestKeyID, "signed by: " + fcTestKeyID + ", " + strings.Repeat("0b", 16), "verify.txt does not say that the offline catalogue key"},
		{"another kind came in", "adopt/night/bundles-after.txt", "services|101", "dnsroot|5|active|\nservices|101", "bundles of other kinds were"},
		{"another kind came in late", "adopt/night/bundles-end.txt", "services|101", "dnsroot|5|active|\nservices|101", "are [\"dnsroot|5|active|\" \"node|7|active|\"] in bundles-end.txt"},
		{"a file left behind by the move", facts("held-inbox"), "inbox_moved=3", "inbox_moved=2", "held-inbox: inbox_moved"},
		{"another services bundle came in", "adopt/night/bundles-after.txt", "services|101", "services|102|staged|\nservices|101", "came in while the inbox was open"},
		{"the closed inbox not listed", facts("night"), "inbox_after_close=0", "inbox_after_close=unread", "night: inbox_after_close"},
		{"the inbox not listed before", facts("night"), "inbox_before_open=0", "inbox_before_open=unread", "night: inbox_before_open"},
		{"the night's bundle not active", "adopt/night/after-import.txt", "services|101|active|", "services|101|staged|", "the night's bundle 101 is not active"},
		{"no bundle staged for the held base", "adopt/held-base/after.txt", "services|100|staged|", "services|100|failed|import_failed", "no services bundle is staged"},
		{"a file left in the closed inbox", facts("night"), "inbox_after_close=0", "inbox_after_close=1", "night: inbox_after_close"},
		{"the planted name taken for a release's", "adopt/held-inbox/inbox-files.txt", "UNKNOWN .planted", "/opt/ctrlz/releases/1/bundles/x.ctrlz .planted", "does not name the planted file UNKNOWN"},
		{"a name raw on the terminal", "adopt/held-inbox/inbox.txt", fcPlantedListed, fcPlantedListed + "\n.planted\x1b[8m", "inbox.txt holds a control character"},
		{"no backup", "adopt/backup/backup.txt", "timeline", "nothing", "backup: backup.txt names no base backup"},
		{"the reading stop wrong", facts("day-reading"), "stop_both=0|1|2", "stop_both=0|1|1", "day-reading: stop_both"},
		{"a name in the counts", "adopt/day-reading/day.txt", "filter|government|-|1|1", "filter|government|-|1|1\nrule|x|y|example.org|1", "not counts"},
		{"a redirect with no catalogue", "adopt/day-reading/see.tsv", "day\tnode1\t1\tNOERROR\t11.78.0.1", "day\tnode1\t1\tNOERROR\t192.0.2.10", "day-reading: day: node1 gave"},
		{"the expired file taken past the other", facts("held-inbox"), "refusals_expired=0", "refusals_expired=3", "held-inbox: refusals_expired"},
		{"the closed inbox read once", facts("held-inbox"), "refusals_wrong-key=8", "refusals_wrong-key=1", "1 times in two minutes"},
		{"a release file named", "adopt/held-inbox/inbox-files.txt", "UNKNOWN " + fcTestSHA("e"), "/opt/ctrlz/releases/1/bundles/x.ctrlz " + fcTestSHA("e"), "does not name the wrong-key file UNKNOWN"},
		{"import into the closed inbox", facts("held-inbox"), "import-closed_exit=1", "import-closed_exit=0", "took a file into the closed inbox"},
		{"the hold not back", facts("held-inbox"), "end_hold_inbox=root:65532 750", "end_hold_inbox=65532:65532 700", "held-inbox: end_hold_inbox"},
		{"an expired file passed", facts("refused"), "verify-expired_exit=1", "verify-expired_exit=0", "bundle verify passed the expired file"},
		{"refused for another reason", "adopt/refused/refusals-expired.log", "not_fresh", "bad_file", "does not refuse the expired file as not_fresh"},
		{"a refused bundle listed", facts("refused"), "bundle_rows=0", "bundle_rows=1", "refused: bundle_rows"},
		{"a held base published", "adopt/held-base/after.txt", "compiler|warning|1", "1|current", "a catalogue version was made of a held base"},
		{"no warning of a missing catalogue before the night", "adopt/night/before.txt", "catalog_missing\n", "", "does not name the compiler's alert catalog_missing"},
		{"a node withdrawn at the night's start", facts("night"), "start_node2_withdrawn=f", "start_node2_withdrawn=t", "night: start_node2_withdrawn"},
		{"a node left withdrawn by a case", facts("second-base"), "end_node2_withdrawn=f", "end_node2_withdrawn=t", "second-base: end_node2_withdrawn"},
		{"the night's base is the second", facts("night"), "second_rows=0", "second_rows=1000", "night: second_rows"},
		{"the second base not in the panel", facts("second-base"), "second_rows=1000", "second_rows=0", "second-base: second_rows"},
		{"the first base did not come back", facts("restore"), "second_rows=0", "second_rows=1000", "restore: second_rows"},
		{"no row from before the aside", "adopt/aside/rollout.tsv", "3299|node1|1|3298|12|f\n3299|node2|1|3298|12|f\n", "", "was not read before the catalogue was set aside"},
		{"a failover alert left open", "adopt/numbers/alerts.txt", "compiler|warning|1", "compiler|warning|1\nfailover_flapping|warning|1", "the alert failover_flapping is open"},
		{"another alert of the compiler", "adopt/numbers/alerts.txt", "catalog_missing", "catalog_missing\ncatalog_invalid", "want no compiler alert but catalog_missing"},
		{"no alert after the last restore", "adopt/numbers/alerts.txt", "catalog_restored|critical|1\n", "", "catalog_restored is not open"},
		{"the alerts not read at the end", facts("numbers"), "alerts_exit=0", "alerts_exit=1", "numbers: alerts_exit"},
		{"a held base not counted", facts("held-base"), "end_held=1", "end_held=0", "held after and 0 before"},
		{"a held base touched a node", facts("held-base"), "end_node1_tables=none", "end_node1_tables=t9", "held-base: node1_tables changed"},
		{"a catalogue hash not read", facts("held-base"), "end_node2_tables=none", "end_node2_tables=", "held-base: end_node2_tables is empty"},
		{"a full disk", facts("night"), "disk_free=40000000000 40000000000", "disk_free=9000000000 40000000000", "under 10 GB there is no night"},
		{"the import took the disk", facts("night"), "disk_free_after=39900000000", "disk_free_after=38000000000", "more than 1 GB"},
		{"little memory", facts("night"), "memory_free=4000000000", "memory_free=2000000000", "under 2500 MB"},
		{"a node disk full", facts("night"), "node2_disk_free=8000000000", "node2_disk_free=4000000000", "node2 has 4000000000 bytes free"},
		{"ctrlz-dns grew", facts("night"), "node1_dns_memory_after=60000000", "node1_dns_memory_after=300000000", "ctrlz-dns of node1 grew"},
		{"a wrong kind of file", "adopt/night/verify.txt", "kind:      services", "kind:      node", "verify.txt does not say"},
		{"a node silent before", "adopt/night/before.txt", "2|active|f||10|7", "2|active|f||10|90", "before the import a node reads"},
		{"a location saved", facts("night"), "stop_before=0|1|0", "stop_before=1|1|0", "night: stop_before"},
		{"Iran redirected before", "adopt/night/names-before.txt", "ok.vmlab-faults.com [11.78.0.1", "ok.vmlab-faults.com [192.0.2.10", "ok.vmlab-faults.com of node1"},
		{"doctor red with the inbox open", "adopt/night/doctor-open.txt", "ok   service directories", "FAIL service directories", "with the inbox open doctor fails"},
		{"another row red after", "adopt/night/doctor.txt", "ok   services  ", "FAIL services  ", "after the night doctor fails"},
		{"a late current version", facts("night"), "current_at=2040", "current_at=2700", "current_at is 700 s after import_at"},
		{"no second base accepted", "adopt/night/after-import.txt", "own/government|accepted|", "own/government|held|", "own/government is not accepted"},
		{"the primary first", "adopt/night/rollout.tsv", "2065|node1|-|", "2000|node1|1|", "node1 on version 1 before node2"},
		{"a service not blocked after", "adopt/night/names-after.txt", "svc.vmlab-faults.com [0.0.0.0", "svc.vmlab-faults.com [11.78.0.1", "night: names-after.txt"},
		{"a new alert", "adopt/night/watch-2.txt", "catalog_filter_unavailable|warning|31", "catalog_node_lag|warning|1", "the alert catalog_node_lag is open"},
		{"the nodes apart", "adopt/night/watch-1.txt", "2|active|f|1|12|9", "2|active|f|1|11|9", "have not applied the same"},
		{"a lost question of the probe", "adopt/night/probe.txt", "node2 asked=900 lost=0", "node2 asked=900 lost=2", "probe of node2 asked 900 and lost 2"},
		{"the site closed by a location", "adopt/location/see.tsv", "without\tnode2\t1\tNOERROR\t11.78.0.1", "without\tnode2\t1\tNOERROR\t10.77.0.212", "without: node2 gave"},
		{"Docker never stopped", facts("restart-dns"), "end_worker=0 2026-01-01T00:50:00Z", "end_worker=0 2026-01-01T00:00:00Z", "Docker was never stopped"},
		{"the worker died between cases", facts("location"), "start_worker=0 2026-01-01T00:00:00Z", "start_worker=1 2026-01-01T00:00:00Z", "it was restarted"},
		{"no catalogue after a reboot", "adopt/restart-node/names.txt", "10.77.0.12 gov.vmlab-faults.com [0.0.0.0", "10.77.0.12 gov.vmlab-faults.com [11.78.0.1", "restart-node: names.txt"},
		{"not aside long enough", facts("aside"), "end_at=4300", "end_at=3900", "aside for 600 s"},
		{"the panel names a catalogue that is aside", "adopt/aside/rollout.tsv", "3900|node2|-|", "3900|node2|1|", "on version \"1\" while its catalogue was aside"},
		{"the panel slow to show it", "adopt/aside/rollout.tsv", "3320|node2|1|", "3420|node2|1|", "while its catalogue was aside, want - (none)"},
		{"the primary loses its version", "adopt/aside/rollout.tsv", "3600|node1|1|", "3600|node1|-|", "the panel showed node1 on version"},
		{"the panel read twice", "adopt/aside/rollout.tsv", "4200|node2|-|", "4200|other|-|", "was read 2 times"},
		{"a node withdrawn by the aside", "adopt/aside/rollout.tsv", "3900|node2|-|3899|12|f", "3900|node2|-|3899|12|t", "dns_withdrawn of node2 went from"},
		{"a node withdrawn before the aside", "adopt/aside/rollout.tsv", "3299|node2|1|3298|12|f", "3299|node2|1|3298|12|t", "before the catalogue was set aside"},
		{"the primary withdrawn", "adopt/aside/rollout.tsv", "3600|node1|1|3599|12|f", "3600|node1|1|3599|12|t", "node1 read dns_withdrawn"},
		{"a lag alert within the case", facts("aside"), "back_at=4320\n", "back_at=4320\nnode_lag_alert=1\n", "catalog_node_lag was open"},
		{"the version late after the way back", facts("aside"), "panel_named_s=12", "panel_named_s=90", "90 s after the node answered"},
		{"the version late after damaged tables", facts("aside-damaged"), "panel_named_s=8", "panel_named_s=90", "90 s after the node answered"},
		{"the version never waited for", facts("aside-damaged"), "panel_named_s=8\n", "", "aside-damaged: the fact panel_named_s was not written"},
		{"the hub never answered a node", facts("restart-node"), "away_hub_before=open", "away_hub_before=closed", "restart-node: away_hub_before"},
		{"containers left running", facts("restart-node"), "away_running=0", "away_running=11", "restart-node: away_running"},
		{"the hub still up", facts("restart-node"), "away_hub=closed", "away_hub=open", "restart-node: away_hub is"},
		{"the hub still up for the DNS restarts", facts("restart-dns"), "away_hub=closed", "away_hub=open", "restart-dns: away_hub is"},
		{"the panel not proven away", facts("restart-node"), "away_at=3095\n", "", "restart-node: the fact away_at was not written"},
		{"proven away only afterwards", facts("restart-node"), "away_at=3095", "away_at=3150", "was proven away at 3150, after node2_restart_at"},
		{"the rule not taken aside", "adopt/aside/policy.tsv", "node2\tafter\tNOERROR\t0.0.0.0", "node2\tafter\tNOERROR\t11.78.0.1", "node2 did not take the new rule"},
		{"the catalogue back by itself", facts("aside"), "sample_2_answers=" + fcAnswers("before"), "sample_2_answers=" + fcAnswers("after"), "aside: sample_2_answers"},
		{"damaged tables still used", facts("aside-damaged"), "damaged_answers=" + fcAnswers("before"), "damaged_answers=" + fcAnswers("after"), "aside-damaged: damaged_answers"},
		{"the cut dropped nothing", facts("second-base"), "cut_dropped=yes", "cut_dropped=no", "second-base: cut_dropped"},
		{"the cut node lost its catalogue", facts("second-base"), "node1_cut_tables=t1", "node1_cut_tables=none", "second-base: node1_cut_tables"},
		{"the cut node late", facts("second-base"), "node1_caught_up_at=4700", "node1_caught_up_at=5000", "400 s after healed_at"},
		{"restore made no version", facts("restore"), "new_version=3", "new_version=2", "not a version above"},
		{"Build now refused", facts("add-name"), "rebuild_code=202", "rebuild_code=500", "Build now was answered"},
		{"the broken base built", facts("build-fails"), "request_state=failed", "request_state=done", "want failed and done"},
		{"a failed build touched a node", facts("build-fails"), "refused_node2_tables=t4", "refused_node2_tables=t9", "build-fails: node2_tables changed"},
		{"the alert stays", facts("build-fails"), "build_failed_alerts_after=0", "build_failed_alerts_after=1", "build_failed_alerts_after"},
		{"a number not measured", facts("numbers"), "node1_catalog_bytes=2600000\n", "", "the fact node1_catalog_bytes was not written"},
		{"an empty number", facts("numbers"), "night_node_gap_s=80", "night_node_gap_s=-", "night_node_gap_s is"},
		{"a slow build", facts("numbers"), "build_s=18", "build_s=700", "build_s is 700 s"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := maps.Clone(good)
			if !strings.Contains(e[tc.file], tc.old) {
				t.Fatalf("%s holds no %q", tc.file, tc.old)
			}
			e[tc.file] = strings.Replace(e[tc.file], tc.old, tc.new, 1)
			got, _ := fcTestJudge(t, e)
			if !strings.Contains(strings.Join(got, "\n"), tc.want) {
				t.Errorf("want a finding with %q, got:\n%s", tc.want, strings.Join(got, "\n"))
			}
		})
	}
}

// The series over the whole run can fail: a lost question, a restart that takes too long, a wrong answer at its moment, and
// the order and the time of the two nodes.
//
// Mutations: a restart window made wider or for both nodes, a phase that allows either answer for good, the gap read with the
// nodes swapped, and a stream left out of the thirty.
func TestFirstCatJudgeReadsTheSeries(t *testing.T) {
	good := fcTestEvidence()
	at := func(node string, a, b int, kind, rcode, answer string) func(int, string, string, string) (string, string) {
		return func(t int, n, _, k string) (string, string) {
			if n == node && t >= a && t < b && (kind == "" || k == kind) {
				return rcode, answer
			}
			return "", ""
		}
	}
	// switched makes the node take the catalogue at `on` instead.
	switched := func(node string, on, was int) func(int, string, string, string) (string, string) {
		return func(t int, n, _, k string) (string, string) {
			switch {
			case n != node || t < min(on, was) || t >= max(on, was):
				return "", ""
			case on < was:
				return "NOERROR", fcValue("after", k)
			}
			return "NOERROR", fcValue("before", k)
		}
	}
	for _, tc := range []struct {
		name, want string
		mod        func(int, string, string, string) (string, string)
	}{
		{"a lost question", "node1: 1 questions or streams lost outside a restart", func(t int, n, p, k string) (string, string) {
			if n == "node1" && t == 2500 && p == "dot" && k == "ok" {
				return "FAIL", "-"
			}
			return "", ""
		}},
		{"a refusal during the other node's restart", "node1: 15 questions or streams lost outside a restart", at("node1", 3100, 3105, "", "REFUSED", "-")},
		{"a slow dns restart", "silent too long in a restart", at("node2", 3000, 3015, "", "FAIL", "-")},
		{"a reboot that takes too long", "silent too long in a restart", at("node2", 3100, 3410, "", "FAIL", "-")},
		{"an Iranian name redirected", "node2: 3 questions or streams answered wrongly", at("node2", 2200, 2205, "ok", "NOERROR", fcRedirect)},
		{"no catalogue for a moment", "answered wrongly", at("node1", 2700, 2705, "svc", "NOERROR", adoptAllowed)},
		{"the catalogue before the import", "answered wrongly", at("node1", 1500, 1505, "gov", "NOERROR", adoptBlocked)},
		{"the catalogue left when set aside", "answered wrongly", at("node2", 3400, 3500, "red", "NOERROR", fcRedirect)},
		{"the added name redirected again", "answered wrongly", at("node1", 5500, 5505, "red", "NOERROR", fcRedirect)},
		{"the added name never built", "did not answer the added name with the site", at("node2", fcTestAdded, fcTestEnd+1, "red", "NOERROR", fcRedirect)},
		{"the primary too soon", "node1 took the catalogue 10 s after node2", switched("node1", 2070, fcTestNode1On)},
		{"the primary too late", "node1 took the catalogue 140 s after node2", switched("node1", 2200, fcTestNode1On)},
		{"the primary first", "node1 took the catalogue -40 s after node2", switched("node1", 2020, fcTestNode1On)},
		{"a node that never takes it", "node1 never answered with the catalogue after the import", switched("node1", fcTestEnd+1, fcTestNode1On)},
		{"a stream not asked", "node2 doh svc was never asked", func(_ int, n, p, k string) (string, string) {
			if n == "node2" && p == "doh" && k == "svc" {
				return "drop", ""
			}
			return "", ""
		}},
		{"a hole in the series", "was not asked for", at("node1", 2500, 2530, "", "drop", "")},
		{"the series cut short", "was asked from", at("node1", 5900, fcTestEnd+1, "", "drop", "")},
		{"silent to the end", "did not answer again", func(t int, n, _, _ string) (string, string) {
			// A restart that never ends: the aside window is moved over the end of the series by its own facts below.
			if n == "node2" && t >= 5990 {
				return "FAIL", "-"
			}
			return "", ""
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := maps.Clone(good)
			e["adopt/run/dns.tsv"] = fcTestDNS(tc.mod)
			if tc.name == "silent to the end" {
				e["adopt/aside-damaged/facts.txt"] = strings.Replace(e["adopt/aside-damaged/facts.txt"], "back_at=4450", "back_at=6000", 1)
			}
			got, _ := fcTestJudge(t, e)
			if !strings.Contains(strings.Join(got, "\n"), tc.want) {
				t.Errorf("want a finding with %q, got:\n%s", tc.want, strings.Join(got, "\n"))
			}
		})
	}
}
