package vmlab

import (
	"time"
)

// What the judges of the three-node scenarios share: the addresses, the streams of scripts/vmlab/faultlib.sh's hostname plan,
// and the clauses over them. A stream is named by its client and its question, so that a clause is one protocol of one
// client: a protocol that was never asked is red by itself.

const (
	clusterNode1 = "10.77.0.111"
	clusterNode2 = "10.77.0.112"
	clusterNode3 = "10.77.0.113"

	// The longest silence of one stream: a question every second, three seconds for a new connection and two for a held one,
	// and a resolver that waits two seconds for a dead name server.
	clusterGap = 15 * time.Second
	zoneGap    = 10 * time.Second
)

var clusterProtos = []string{"doh", "dot", "doq"}

// clusterQuestion is one question of a client of the hostname plan, with its right answer.
type clusterQuestion struct {
	question string
	right    reply
}

var (
	// Endpoint 1's own blocked name, and the other customer's, which its policy allows.
	clusterQuestions = []clusterQuestion{
		{"blocked", reply{Outcome: "NOERROR", Answer: "0.0.0.0"}},
		{"allowed", reply{Outcome: "NOERROR", Answer: faultAnswer}},
	}
	// refusing are the answers of a node that is starting or gone: no address at all.
	refusing = []reply{{Outcome: "REFUSED"}, {Outcome: "TIMEOUT"}, {Outcome: "CLOSED"}, {Outcome: "ERROR"}, {Outcome: "SERVFAIL"}}
)

func noerror(answer string) reply { return reply{Outcome: "NOERROR", Answer: answer} }

// forStreams builds one clause for each protocol and question of a client. The client `other` is the second customer: it asks
// over DoH alone, and each of its names is the other way round, which its right answers already say.
func forStreams(client string, build func(name string, a ask, right []reply) clause) []clause {
	protos := clusterProtos
	if client == "other" {
		protos = []string{"doh"}
	}
	var out []clause
	for _, q := range clusterQuestions {
		for _, p := range protos {
			out = append(out, build(client+"-"+q.question+"-"+p, ask{Client: client, Proto: p, Question: q.question}, []reply{q.right}))
		}
	}
	return out
}

// onServer wants every answer of a client right and from one node: the precondition of a case, without which a move that had
// already happened would pass.
func onServer(spec string, w window, client, server string) []clause {
	return forStreams(client, func(name string, a ask, right []reply) clause {
		a.Server = server
		return clause{Name: name + "-on-" + lastOctet(server) + "-" + w.from, Spec: spec, Kind: always, From: w.from, To: w.to, Ask: a, Right: right, Gap: clusterGap}
	})
}

// movesTo wants a client answered by the node `on` at most max after the first mark, and by it from then on.
func movesTo(spec string, w window, client, on string, max time.Duration) []clause {
	return forStreams(client, func(name string, a ask, right []reply) clause {
		return clause{Name: name + "-moves-" + w.from, Spec: spec, Kind: moves, From: w.from, To: w.to, Ask: a, Right: right, On: on, Max: max, Gap: clusterGap}
	})
}

// clientsRight wants every answer of a client right all through the window, whichever node gave it.
func clientsRight(spec string, w window, client string) []clause {
	return forStreams(client, func(name string, a ask, right []reply) clause {
		return clause{Name: name + "-right-" + w.from, Spec: spec, Kind: always, From: w.from, To: w.to, Ask: a, Right: right, Gap: clusterGap}
	})
}

func lastOctet(a string) string {
	for i := len(a) - 1; i >= 0; i-- {
		if a[i] == '.' {
			return a[i+1:]
		}
	}
	return a
}

// slowRight wants the slow held streams, which have a question open for most of each second, answered all through the window:
// a drain that closed a connection under an open question is a CUT row, which is no right answer (PROOF-4).
func slowRight(spec string, w window) []clause {
	var out []clause
	for _, p := range []string{"doh", "doq"} {
		out = append(out, clause{Name: "slow-allowed-" + p + "-right-" + w.from, Spec: spec, Kind: always, From: w.from, To: w.to,
			Ask: ask{Client: "slow", Proto: p, Question: "allowed"}, Right: []reply{noerror(faultAnswer)}, Gap: clusterGap})
	}
	return out
}

// zoneHolds wants the table node `asked` (n1, n2 or n3) applied to answer one of the right replies all through the window.
func zoneHolds(spec string, w window, asked string, right ...reply) clause {
	return clause{Name: "zone-" + asked + "-holds-" + w.from, Spec: spec, Kind: always, From: w.from, To: w.to,
		Ask: ask{Client: "zone", Question: asked}, Right: right, Gap: zoneGap}
}

// zoneTurns wants the node `asked` to answer with the address `want` at least min and at most max after the first mark, and
// to keep it: when its table was applied.
func zoneTurns(spec string, w window, asked, want string, min, max time.Duration) clause {
	return clause{Name: "zone-" + asked + "-turns-" + w.from, Spec: spec, Kind: recovers, From: w.from, To: w.to,
		Ask: ask{Client: "zone", Question: asked}, Right: []reply{noerror(want)}, Min: min, Max: max, Gap: zoneGap}
}

// becomes wants a fact to read `want` at most max after the mark.
func becomes(spec, fact, want, from string, max time.Duration) clause {
	return clause{Name: fact + "-" + want + "-" + from, Spec: spec, Kind: reaches, From: from, Fact: fact, Want: want, Max: max}
}

// stays wants every reading of a fact in the window to be `want`.
func stays(spec string, w window, fact, want string, gap time.Duration) clause {
	return clause{Name: fact + "-stays-" + want, Spec: spec, Kind: holds, From: w.from, To: w.to, Fact: fact, Want: want, Gap: gap}
}

func clauses(parts ...any) []clause {
	var out []clause
	for _, p := range parts {
		switch v := p.(type) {
		case clause:
			out = append(out, v)
		case []clause:
			out = append(out, v...)
		}
	}
	return out
}
