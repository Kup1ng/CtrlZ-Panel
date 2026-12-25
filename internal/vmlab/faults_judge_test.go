package vmlab

import (
	"slices"
	"time"
)

// The judge of the scenario `faults` (p6-ops 11.6.1): row T-074 and the case table of p4-nodes 11.5 as clauses over what
// scripts/vmlab/steps-faults.sh wrote. A figure with no source in a sentence of the spec is set in that table and confirmed or
// changed by the first green run (D31).

const (
	faultsWord = "faults"

	// faultAnswer is what the lab's authority answers for every name under its suffix; FAULT_ANSWER of the step file.
	faultAnswer = "11.78.0.1"
	// faultGap is the longest silence of one stream: a question every two seconds with three seconds to answer.
	faultGap = 15 * time.Second
	// faultReadGap is the longest time between two readings of one fact of a case that must hold.
	faultReadGap = 30 * time.Second
)

var faultProtos = []string{"udp", "tcp", "dot", "doh", "doq", "doh3"}

// faultStream is one client asking one question, with its right answers.
type faultStream struct {
	client, question string
	right            []reply
}

var (
	faultBlocked = []reply{{Outcome: "NOERROR", Answer: "0.0.0.0"}}
	faultAllowed = []reply{{Outcome: "NOERROR", Answer: faultAnswer}}

	// The two Endpoints, each asking its own blocked name, the other's (right for it only unfiltered by the other's rule), and
	// the first also a name no cache holds.
	faultE1 = []faultStream{{"e1", "blocked", faultBlocked}, {"e1", "allowed", faultAllowed}, {"e1", "fresh", faultAllowed}}
	faultE2 = []faultStream{{"e2", "blocked", faultBlocked}, {"e2", "allowed", faultAllowed}}
	faultEs = append(append([]faultStream{}, faultE1...), faultE2...)

	// The zone answers of 8a.5, asked over UDP from a source no Endpoint claims.
	faultZone = []faultStream{
		{"zone", "host", []reply{{Outcome: "NOERROR", Answer: "10.77.0.111"}, {Outcome: "NOERROR", Answer: "10.77.0.112"}}},
		{"zone", "apex", []reply{{Outcome: "NOERROR", Answer: "ns1.dns.lab.test."}, {Outcome: "NOERROR", Answer: "ns2.dns.lab.test."}}},
		{"zone", "ns1", []reply{{Outcome: "NOERROR", Answer: "10.77.0.111"}}},
	}

	faultFreeProtos = []string{"free-udp", "free-tcp"}

	// noAnswer are the outcomes that are a failure and never another policy: nothing came back, or it says so.
	faultNoAnswer = []reply{{Outcome: "SERVFAIL"}, {Outcome: "REFUSED"}, {Outcome: "TIMEOUT"}, {Outcome: "CLOSED"}, {Outcome: "TC"}, {Outcome: "ERROR"}, {Outcome: "TLSERR"}}
	// nothingBound is what a question meets where no listener is bound.
	faultNothingBound = []reply{{Outcome: "CLOSED"}, {Outcome: "TIMEOUT"}, {Outcome: "ERROR"}}
)

// window is the two marks a clause counts between.
type window struct{ from, to string }

// faultBack wants every stream right again on every protocol within max of the first mark. One clause each, so that a protocol
// the clients never asked over is red by itself.
func faultBack(spec string, w window, max time.Duration, protos []string, streams []faultStream) []clause {
	var out []clause
	for _, s := range streams {
		for _, p := range protos {
			out = append(out, clause{Name: s.client + "-" + s.question + "-" + p + "-back-" + w.from, Spec: spec, Kind: recovers,
				From: w.from, To: w.to, Ask: ask{Client: s.client, Proto: p, Question: s.question}, Right: s.right, Max: max, Gap: faultGap})
		}
	}
	return out
}

// faultAlways wants every answer of every stream right, on every protocol, all through the window.
func faultAlways(spec string, w window, protos []string, streams []faultStream) []clause {
	var out []clause
	for _, s := range streams {
		for _, p := range protos {
			out = append(out, clause{Name: s.client + "-" + s.question + "-" + p + "-always", Spec: spec, Kind: always,
				From: w.from, To: w.to, Ask: ask{Client: s.client, Proto: p, Question: s.question}, Right: s.right, Gap: faultGap})
		}
	}
	return out
}

// faultNever wants every answer of a stream to be right or one of the failures: never the answer of another policy, never an
// unfiltered one.
func faultNever(name, spec string, w window, failures []reply, streams []faultStream) []clause {
	var out []clause
	for _, s := range streams {
		out = append(out, clause{Name: s.client + "-" + s.question + "-" + name, Spec: spec, Kind: always, From: w.from, To: w.to,
			Ask: ask{Client: s.client, Question: s.question}, Right: append(append([]reply{}, s.right...), failures...), Gap: faultGap})
	}
	return out
}

func faultReaches(spec, from, fact, want string, max time.Duration) clause {
	return clause{Name: fact + "-" + want, Spec: spec, Kind: reaches, From: from, Fact: fact, Want: want, Max: max}
}

func faultChanges(spec, from, fact string, max time.Duration) clause {
	return clause{Name: fact + "-changes", Spec: spec, Kind: changes, From: from, Fact: fact, Max: max}
}

// faultFree wants the free path to answer (answered) or to refuse (a node that has not heard the hub since it started keeps no
// server time and refuses a free query, internal/agent/freefacts of the Node).
func faultFree(spec string, w window, max time.Duration, answered bool) []clause {
	right := []reply{{Outcome: "REFUSED"}}
	name := "refused"
	if answered {
		right, name = faultAllowed, "answers"
	}
	var out []clause
	for _, p := range faultFreeProtos {
		out = append(out, clause{Name: p + "-" + name + "-" + w.from, Spec: spec, Kind: recovers, From: w.from, To: w.to,
			Ask: ask{Client: "free", Proto: p}, Right: right, Max: max, Gap: faultGap})
	}
	return out
}

// faultFreeNever wants the free path to give no other than these outcomes.
func faultFreeNever(spec string, w window, right []reply) []clause {
	var out []clause
	for _, p := range faultFreeProtos {
		out = append(out, clause{Name: p + "-never-else", Spec: spec, Kind: always, From: w.from, To: w.to,
			Ask: ask{Client: "free", Proto: p}, Right: right, Gap: faultGap})
	}
	return out
}

// faultCase is one case of one run. node1 stamps the mark dns-start with its own clock, which has no time source while the panel is
// off, so the judge puts that mark on the host's clock. Every other mark and every fact is the host's, and the series are the
// client's, which has to be in step.
func faultCase(name string, parts ...[]clause) evidenceCase {
	c := evidenceCase{Name: name, Runs: 1, Machines: []string{"client"}}
	for _, p := range parts {
		c.Clauses = append(c.Clauses, p...)
	}
	if slices.ContainsFunc(c.Clauses, func(cl clause) bool { return cl.From == "dns-start" }) {
		c.Stamps = map[string]string{"dns-start": roleNode1}
	}
	return c
}

// faultRebooted is what holds after every reboot of node1 with the panel off, a damaged current config or not.
func faultRebooted() [][]clause {
	const (
		rBack   = "p4-nodes 11.5: every listener is right within 30 s of the start of ctrlz-dns on that boot"
		rZone   = "p4-nodes 11.5: the zone names are REFUSED before a table is in use, and answered at most 45 s after that start"
		rNever  = "p4-nodes 11.5: never another policy and never an unfiltered answer"
		rBoot   = "p4-nodes 11.5: a new boot id"
		rPanel  = "p4-nodes 11.5: hub_unreachable is in the journal"
		rFree   = "p4-nodes 7.2 and SC 5.2a: a node that has not heard the hub since its start refuses the free path"
		zoneMax = 45 * time.Second
	)
	after := window{"dns-start", "end"}
	zoneNever := faultNever("never-else", rZone, window{"reboot", "end"}, []reply{{Outcome: "REFUSED"}, {Outcome: "TIMEOUT"}, {Outcome: "CLOSED"}, {Outcome: "ERROR"}}, faultZone)
	return [][]clause{
		{faultChanges(rBoot, "reboot", "boot_id", 180*time.Second), faultReaches(rPanel, "dns-start", "hub_unreachable", "yes", 90*time.Second)},
		faultBack(rBack, after, 30*time.Second, faultProtos, faultEs),
		faultNever("never-else", rNever, window{"reboot", "end"}, faultNoAnswer, faultEs),
		faultBack(rZone, after, zoneMax, []string{"udp"}, faultZone),
		zoneNever,
		faultFree(rFree, after, 30*time.Second, false),
		faultFreeNever(rFree, after, []reply{{Outcome: "REFUSED"}, {Outcome: "TIMEOUT"}, {Outcome: "CLOSED"}, {Outcome: "ERROR"}}),
	}
}

func faultsCases() []evidenceCase {
	const (
		healthy = "p6-ops 11.6.1: before the faults every listener answers, so that a later silence means the fault"
		damaged = "p4-nodes 11.5: each file is damaged, and its hash read before and after"
		curr    = "p4-nodes 7.2: the previous generation is loaded when the current fails, and config_fallback says previous"
		both    = "p4-nodes 11.5: with both generations corrupt dns binds only Plain UDP and TCP on DNS_IP, right within 30 s"
		closed  = "p4-nodes 11.5: no encrypted listener and no FREE_IP listener is bound, and nothing answers as another Endpoint"
		back    = "p4-nodes 11.5: then the panel returns: every listener is right within 120 s, with nobody touching the node"
		cut     = "p4-nodes 11.5 and D167 item 2: an Endpoint whose profile cannot be read gets SERVFAIL within 60 s, never another policy"
		other   = "p4-nodes 11.5: the other Endpoint stays right, with no failed question"
		cutSaid = "p4-nodes 11.5: endpoint_cut is in the journal, and cleared after the panel returns"
		cutBack = "p4-nodes 11.5: after the panel returns the Endpoint is right within 120 s"
		cached  = "p4-nodes 11.5: during it a blocked name and a name in the cache are right"
		never   = "p4-nodes 11.5: an uncached name gives SERVFAIL and never a wrong answer, and is right within 30 s"
		pids    = "p4-nodes 11.5: both units run with a new process id within 20 s"
		down    = "p4-nodes 11.5: unbound_down is in the journal, and the hub withdraws nothing"
		xrayDNS = "p4-nodes 11.5: the active Xray slot is killed and no DNS question fails"
		xrayNew = "p4-nodes 11.5: the slot runs with a new process id within 30 s, and no xray_down alert is open after 60 s"
	)
	all := window{"start", "end"}

	baseline := faultCase("baseline",
		faultBack(healthy, all, 60*time.Second, faultProtos, faultEs),
		faultBack(healthy, all, 60*time.Second, []string{"udp"}, faultZone),
		faultFree(healthy, all, 60*time.Second, true),
		// The count of listeners that must read zero later is shown to see them here.
		[]clause{faultReaches(healthy, "start", "enc_listening", "yes", 60*time.Second), faultReaches(healthy, "start", "free_listening", "yes", 60*time.Second)},
	)

	reboot := faultCase("reboot-panel-off", faultRebooted()...)

	current := faultCase("config-current", append(faultRebooted(), []clause{
		faultChanges(damaged, "damage", "current_sha", 10*time.Second),
		faultReaches(curr, "dns-start", "config_fallback", "previous", 60*time.Second),
	})...)

	away, returned := window{"dns-start", "panel-starts"}, window{"panel-back", "end"}
	configBoth := faultCase("config-both",
		[]clause{
			faultChanges(damaged, "damage", "current_sha", 10*time.Second),
			faultChanges(damaged, "damage", "previous_sha", 10*time.Second),
			faultChanges("p4-nodes 11.5: a new boot id", "reboot", "boot_id", 180*time.Second),
			faultReaches(both, "dns-start", "config_fallback", "plain-only", 60*time.Second),
			{Name: "no-encrypted-listener", Spec: closed, Kind: holds, From: "settled", To: "panel-starts", Fact: "enc_listeners", Want: "0", Gap: faultReadGap},
			{Name: "no-free-listener", Spec: closed, Kind: holds, From: "settled", To: "panel-starts", Fact: "free_listeners", Want: "0", Gap: faultReadGap},
		},
		faultBack(both, away, 30*time.Second, []string{"udp", "tcp"}, faultEs),
		faultEncryptedSilent(closed, away),
		faultFreeNever(closed, away, faultNothingBound),
		faultBack(back, returned, 120*time.Second, faultProtos, faultEs),
		faultBack(back, returned, 120*time.Second, []string{"udp"}, faultZone),
		faultFree(back, returned, 120*time.Second, true),
		faultNever("never-else", closed, window{"reboot", "end"}, faultNoAnswer, faultEs),
	)

	// The Endpoint that is cut is answered only with failures; REFUSED is none the spec allows for it.
	cutFailures := []reply{{Outcome: "SERVFAIL"}, {Outcome: "TIMEOUT"}, {Outcome: "CLOSED"}, {Outcome: "TC"}, {Outcome: "ERROR"}}
	var cutStreams, onlyServfail []faultStream
	for _, s := range faultE1 {
		cutStreams = append(cutStreams, faultStream{s.client, s.question, []reply{{Outcome: "SERVFAIL"}}})
		onlyServfail = append(onlyServfail, faultStream{s.client, s.question, nil})
	}
	record := faultCase("record",
		[]clause{
			faultChanges(damaged, "damage", "blob_sha", 10*time.Second),
			faultReaches(cutSaid, "dns-start", "endpoint_cut", "yes", 60*time.Second),
			faultReaches(cutSaid, "panel-back", "endpoint_cut_clear", "yes", 120*time.Second),
		},
		faultBack(cut, window{"dns-start", "panel-starts"}, 60*time.Second, faultProtos, cutStreams),
		faultNever("only-failures", cut, window{"dns-start", "panel-starts"}, cutFailures, onlyServfail),
		faultBack(other, window{"dns-start", "settled"}, 10*time.Second, faultProtos, faultE2),
		faultAlways(other, window{"settled", "end"}, faultProtos, faultE2),
		faultBack(cutBack, returned, 120*time.Second, faultProtos, faultE1),
		faultNever("never-unfiltered", cut, window{"damage", "end"}, faultNoAnswer, faultE1),
	)

	during := window{"kill", "end"}
	held := []faultStream{faultE1[0], faultE1[1], faultE2[0], faultE2[1]}
	servfail := []reply{{Outcome: "SERVFAIL"}, {Outcome: "TIMEOUT"}}
	fresh := []faultStream{faultE1[2]}
	unbound := faultCase("unbound-both",
		[]clause{
			faultChanges(pids, "kill", "pid_unbound", 20*time.Second),
			faultChanges(pids, "kill", "pid_unbound_free", 20*time.Second),
			faultReaches(down, "kill", "unbound_down", "yes", 60*time.Second),
			{Name: "nothing-withdrawn", Spec: down, Kind: holds, From: "kill", To: "end", Fact: "withdrawn", Want: "false", Gap: faultReadGap},
		},
		faultAlways(cached, during, faultProtos, held),
		faultNever("never-wrong", never, during, servfail, fresh),
		faultBack(never, during, 30*time.Second, faultProtos, fresh),
		faultFree(never, during, 30*time.Second, true),
		faultFreeNever(never, during, append(append([]reply{}, faultAllowed...), servfail...)),
	)

	xray := faultCase("xray",
		[]clause{
			faultChanges(xrayNew, "kill", "pid_xray", 30*time.Second),
			{Name: "no-xray-down", Spec: xrayNew, Kind: holds, From: "after60", To: "end", Fact: "xray_down_open", Want: "false", Gap: faultReadGap},
		},
		faultAlways(xrayDNS, during, faultProtos, faultEs),
		faultAlways(xrayDNS, during, []string{"udp"}, faultZone),
		faultFreeNever(xrayDNS, during, faultAllowed),
	)

	return []evidenceCase{baseline, reboot, current, configBoth, record, unbound, xray}
}

// faultEncryptedSilent: on each encrypted protocol no question of any client meets a listener.
func faultEncryptedSilent(spec string, w window) []clause {
	var out []clause
	for _, p := range []string{"dot", "doh", "doq", "doh3"} {
		out = append(out, clause{Name: p + "-nothing-bound", Spec: spec, Kind: always, From: w.from, To: w.to,
			Ask: ask{Proto: p}, Right: faultNothingBound, Gap: faultGap})
	}
	return out
}

func init() {
	registerScenario(scenario{
		Word: faultsWord,
		Steps: []string{"boot", "canary-start", "install-panel", "install-nodes", "authority", "tenant", "baseline",
			"reboot-panel-off", "config-current", "config-both", "record", "unbound-both", "xray", "canary-end"},
		Budget: 150 * time.Minute,
		Nodes:  []string{roleNode1, roleNode2},
		Free:   true,
		Cases:  faultsCases(),
	})
}
