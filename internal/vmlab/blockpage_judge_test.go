package vmlab

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/tools/ostrust/nodeleaf"
)

// The scenario `blockpage` (p6-ops 11.6.1; rows T-404 and T-206 to T-209; scripts/vmlab/steps-blockpage.sh): the block page
// of a real node under the chain the panel and the node made. Two verdicts: the table of what curl, Chrome, DNS and the panel
// answered, and the certificates the nodes sent, read here with crypto/x509.

const (
	bpFileRoot1  = "fault/root-1.pem"
	bpFileRoot2  = "fault/root-2.pem"
	bpFileChain1 = "fault/chain-node1.pem"
	bpFileChain2 = "fault/chain-node2.pem"
	bpFileShop   = "fault/chain-shop.pem"

	// The lab's addresses (lib.sh): the two PROXY_IP, and the authority's answer for a name that is not ours (faultlib.sh).
	bpProxy1 = "10.77.0.211"
	bpProxy2 = "10.77.0.212"
	bpTrue   = "11.78.0.1"

	bpShop = "shop.lab.test"
)

var (
	// The names whose chains are kept: a label bp_new made under customer 1's domain.
	reBPName = regexp.MustCompile(`^bpc[0-9a-f]{12}\.vmlab-page1\.com$`)
	reBPCert = regexp.MustCompile(`^-2[0-9]{2}$`)
	reBPHex  = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// bpMatch: a value of one form.
func bpMatch(text string, re *regexp.Regexp, good, bad string) want {
	return want{text, re.MatchString, good, bad}
}

// bpOtherCertError: Chrome refused the certificate, and not as one of an unknown authority (-202), which is what it says when
// the root is missing. Here the root is installed, so -202 would mean the chain was refused for the wrong reason.
func bpOtherCertError() want {
	return want{"is a certificate error other than -202", func(s string) bool { return reBPCert.MatchString(s) && s != "-202" },
		"-207", "-202"}
}

// bpNoOurAnswer: a DNS answer that gives neither our block answer nor the address of a proxy, "RCODE ANSWERS FIRST_A".
func bpNoOurAnswer() want {
	return want{"is an answer that is neither a block nor our proxy", func(s string) bool {
		f := strings.Fields(s)
		return len(f) == 3 && slices.Contains([]string{"NOERROR", "NXDOMAIN", "REFUSED", "SERVFAIL"}, f[0]) &&
			!slices.Contains([]string{"0.0.0.0", bpProxy1, bpProxy2}, f[2])
	}, "NOERROR 0 -", "NOERROR 1 " + bpProxy1}
}

// blockpageFacts is the table of the scenario: every fact the script writes, and what it must read.
func blockpageFacts() []secFact {
	var out []secFact
	add := func(c, f string, w want) { out = append(out, secFact{c, f, w}) }
	ans := func(a string) want { return eq("NOERROR 1 " + a) }
	served := between(0, 180) // seconds until the node served the name over TLS: 999 says it never did
	const (
		page    = "0 403" // curl's exit and the status of a block page
		unknown = "60 000"
		down    = "0 503"
	)
	// A connection with no Grant is closed with no byte (p4b-proxy 6.5): curl ends with an empty reply or a reset. A dead
	// node or a closed port ends 7 or 28 and is red.
	noByte := oneOf("52 000", "56 000")
	// pageRead: the blocked name, this customer's title and message, and neither of the other customer's.
	pageRead := func(c, prefix string) {
		add(c, prefix+"-name", eq("yes"))
		add(c, prefix+"-title", eq("yes"))
		add(c, prefix+"-message", eq("yes"))
		add(c, prefix+"-other", eq("no"))
	}

	// The state the run begins in: each customer's own domain is blocked with the plain answer, the account has no root, and
	// the page and its certificates appear only when the customer asks for them.
	for _, i := range []string{"1", "2"} {
		add("pages", "before-answer-"+i, ans("0.0.0.0"))
		add("pages", "before-cert-"+i, eq("409 not_ready"))
		add("pages", "cert-"+i, eq("200"))
		add("pages", "fingerprint-"+i, bpMatch("is a SHA-256 in hex", reBPHex, strings.Repeat("a", 64), "none"))
		add("pages", "pem-"+i, eq("same"))
		add("pages", "after-answer-"+i, ans(bpProxy1))
	}
	add("pages", "roots", eq("two"))

	add("no-root", "answer", ans(bpProxy1))
	add("no-root", "wait", served)
	add("no-root", "curl", eq(unknown))
	add("no-root", "curl-page", eq("no"))
	add("no-root", "chrome", eq("-202"))
	add("no-root", "chrome-page", eq("no"))

	add("not-the-page", "page-beside", eq(page))
	// Inside the hour after ctrlz-dns started, the page is our default one (p4b-proxy 4.1).
	add("not-the-page", "page-beside-texts", eq("no"))
	add("not-the-page", "page-beside-form", eq("no"))
	add("not-the-page", "page-beside-up", between(0, 3599))
	add("not-the-page", "redirect-answer", oneOf("NOERROR 2 "+bpProxy1, "NOERROR 2 "+bpProxy2, "NOERROR 1 "+bpProxy1))
	add("not-the-page", "redirect-tls", eq("served"))
	add("not-the-page", "redirect-http", eq("0 204"))
	add("not-the-page", "bypass-answer", ans(bpTrue))
	add("not-the-page", "bypass-cert", eq("no"))
	add("not-the-page", "bypass-http", noByte)
	add("not-the-page", "bypass-page", eq("no"))

	// The hour of the default page (p4b-proxy 4.1) is over on both nodes before a customer's page is read.
	for _, n := range []string{roleNode1, roleNode2} {
		add("settled", n, atLeast(3600))
	}

	for _, i := range []string{"1", "2"} {
		add("http", "answer-"+i, ans(bpProxy1))
		add("http", "curl-"+i, eq(page))
		pageRead("http", "curl-"+i)
		add("http", "chrome-net-"+i, eq("none"))
		pageRead("http", "chrome-"+i)
	}
	// The client machine never asked DNS for the name, and gets nothing of customer 1 while this host is served.
	add("stranger", "before", eq(page))
	add("stranger", "before-title", eq("yes"))
	add("stranger", "http", noByte)
	add("stranger", "http-name", eq("no"))
	add("stranger", "http-title", eq("no"))
	add("stranger", "tls", eq("no"))
	add("stranger", "after", eq(page))
	add("http", "lang-fa", eq("fa"))
	add("http", "lang-en", eq("en"))
	// Recorded and not judged: what Chrome does by itself with a plain HTTP page is Chrome's choice, not ours.
	add("http", "as-it-comes", oneOf("page", "warning", "other"))

	for _, i := range []string{"1", "2"} {
		add("https", "wait-"+i, served)
		add("https", "before-"+i, eq("-202"))
		add("https", "installed-"+i, eq("yes"))
		add("https", "chrome-net-"+i, eq("none"))
		pageRead("https", "chrome-"+i)
		add("https", "curl-"+i, eq(page))
		pageRead("https", "curl-"+i)
		add("https", "cross-curl-"+i, eq(unknown))
		add("https", "cross-beside-"+i, eq(page))
		add("https", "cross-chrome-"+i, eq("-202"))
		add("https", "cross-chrome-page-"+i, eq("no"))
	}
	add("https", "node2-answer", ans(bpProxy2))
	add("https", "wait-node2", served)
	add("https", "node2-curl", eq(page))
	pageRead("https", "node2-curl")
	add("https", "node2-chrome-net", eq("none"))
	pageRead("https", "node2-chrome")
	for _, n := range []string{roleNode1, roleNode2} {
		add("https", "name-"+n, bpMatch("is a name of customer 1's domain", reBPName, "bpc0123456789ab.vmlab-page1.com", "x.vmlab-page2.com"))
	}

	// The root's constraints. The shop name gets a leaf the node signed, which is refused for the constraint and for nothing
	// else; a page opens before and after with the same root.
	add("own-names", "before-beside", eq(page))
	add("own-names", "shop-answer", ans(bpProxy1))
	add("own-names", "shop-wait", served)
	add("own-names", "shop-curl", eq(unknown))
	add("own-names", "shop-curl-reason", eq("excluded subtree violation"))
	add("own-names", "shop-chrome", bpOtherCertError())
	add("own-names", "shop-chrome-page", eq("no"))
	for _, k := range []string{"panel", "admin", "claim", "zone"} {
		add("own-names", k+"-answer", bpNoOurAnswer())
		add("own-names", k+"-cert", eq("no"))
	}
	add("own-names", "after-beside", eq(page))

	for _, i := range []string{"1", "2"} {
		add("unblock", "before-"+i, eq("0 0"))
		add("unblock", "driver-other-"+i, eq("shut"))
		add("unblock", "page-"+i, eq("received"))
		add("unblock", "inbox-"+i, eq("1 1"))
		add("unblock", "inbox-name-"+i, eq("yes"))
		add("unblock", "inbox-message-"+i, eq("yes"))
	}
	// The other inbox after each send: customer 2's is still empty, and then customer 1 still holds its one.
	add("unblock", "other-after-1", eq("0 0"))
	add("unblock", "other-after-2", eq("1 1"))

	add("location-down", "before", eq("served"))
	add("location-down", "seconds-down", between(0, 300))
	add("location-down", "http", eq(down))
	add("location-down", "retry-after", eq("30"))
	add("location-down", "http-title", eq("yes"))
	add("location-down", "http-form", eq("no"))
	add("location-down", "http-texts", eq("no"))
	add("location-down", "lang-default", eq("fa"))
	add("location-down", "https-curl", eq(down))
	add("location-down", "chrome-net", eq("none"))
	add("location-down", "chrome-title", eq("yes"))
	add("location-down", "chrome-form", eq("no"))
	add("location-down", "chrome-texts", eq("no"))
	add("location-down", "seconds-back", between(0, 300))
	add("location-down", "back", eq("served"))

	add("page-off", "before", eq(page))
	add("page-off", "answer", ans("0.0.0.0"))
	add("page-off", "curl", noByte)
	add("page-off", "curl-page", eq("no"))
	add("page-off", "cert", eq("no"))
	add("page-off", "other", eq(page))
	add("page-off", "other-title", eq("yes"))
	add("page-off", "other-tls", eq(page))
	add("page-off", "final-1", eq("1 1"))
	add("page-off", "final-2", eq("1 1"))
	return out
}

func judgeBlockpageFacts(text string) []string {
	facts, p := parseFacts(text)
	out := problems(p)
	for _, f := range blockpageFacts() {
		rs := facts[evidenceKey{f.Case, 1}][f.Fact]
		switch {
		case len(rs) == 0:
			out.add(f.Case, "%s was never read: it must be %s", f.Fact, f.Want.text)
		case len(rs) > 1:
			out.add(f.Case, "%s was read %d times: a step ran twice, or two wrote it", f.Fact, len(rs))
		case !f.Want.ok(rs[0].Value):
			out.add(f.Case, "%s reads %q, and it %s", f.Fact, rs[0].Value, f.Want.text)
		}
	}
	return out
}

// bpOurNames are the names the intermediate must not sign for (p4b-proxy 10.3): the panel's, the admin's, the claim link's and
// the zone's, their parent, and everything under each.
func bpOurNames() []string {
	var out []string
	for _, n := range []string{"panel.lab.test", "admin.lab.test", "verify.lab.test", "dns.lab.test", "lab.test"} {
		out = append(out, n, "."+n)
	}
	return out
}

func bpCerts(p *problems, rel, text string, n int) []*x509.Certificate {
	var out []*x509.Certificate
	rest := []byte(text)
	for {
		var b *pem.Block
		if b, rest = pem.Decode(rest); b == nil {
			break
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			p.add("certificates", "%s holds a block that is no certificate", rel)
			return nil
		}
		out = append(out, c)
	}
	if len(out) != n {
		p.add("certificates", "%s holds %d certificates, want %d", rel, len(out), n)
		return nil
	}
	return out
}

func bpVerify(visited string, leaf, inter, root *x509.Certificate) error {
	roots, inters := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(root)
	inters.AddCert(inter)
	// An hour past the leaf's backdating: the moment it was signed, whatever the age of this log directory.
	_, err := leaf.Verify(x509.VerifyOptions{DNSName: visited, Roots: roots, Intermediates: inters,
		CurrentTime: leaf.NotBefore.Add(nodeleaf.Backdate + time.Hour)})
	return err
}

// judgeBlockpageCerts reads what the nodes sent: customer 1's chain from each node and for the shop name, and the two roots as
// the panel gave them out. facts gives the names that were visited and the fingerprints the panel showed.
func judgeBlockpageCerts(facts string, read func(string) string) []string {
	var p problems
	m, _ := parseFacts(facts) // the facts' own judge reports what is wrong with the file
	fact := func(c, f string) string {
		if rs := m[evidenceKey{c, 1}][f]; len(rs) > 0 {
			return rs[0].Value
		}
		return ""
	}
	var roots []*x509.Certificate
	for i, rel := range []string{bpFileRoot1, bpFileRoot2} {
		c := bpCerts(&p, rel, read(rel), 1)
		if c == nil {
			continue
		}
		sum := sha256.Sum256(c[0].Raw)
		if got := hex.EncodeToString(sum[:]); got != fact("pages", "fingerprint-"+strconv.Itoa(i+1)) {
			p.add("certificates", "%s is not the root whose fingerprint the panel showed", rel)
		}
		if !strings.HasPrefix(c[0].Subject.CommonName, "Ctrl Z Block Page ") || !c[0].IsCA {
			p.add("certificates", "%s is no block page root of the panel: %q", rel, c[0].Subject.CommonName)
		}
		roots = append(roots, c[0])
	}
	if len(roots) != 2 {
		return p
	}
	if roots[0].Equal(roots[1]) {
		p.add("certificates", "both customers have one root")
	}

	for _, ch := range []struct{ rel, name string }{
		{bpFileChain1, fact("https", "name-node1")}, {bpFileChain2, fact("https", "name-node2")}, {bpFileShop, bpShop},
	} {
		c := bpCerts(&p, ch.rel, read(ch.rel), 2)
		if c == nil {
			continue
		}
		leaf, inter := c[0], c[1]
		if inter.CheckSignatureFrom(roots[0]) != nil {
			p.add("certificates", "%s: the intermediate is not signed by customer 1's root", ch.rel)
		}
		if inter.CheckSignatureFrom(roots[1]) == nil {
			p.add("certificates", "%s: the intermediate is signed by customer 2's root too", ch.rel)
		}
		if leaf.CheckSignatureFrom(inter) != nil {
			p.add("certificates", "%s: the leaf is not signed by the intermediate beside it", ch.rel)
		}
		if !strings.HasPrefix(inter.Subject.CommonName, "Ctrl Z Block Page Intermediate ") {
			p.add("certificates", "%s: the second certificate is no intermediate of the panel: %q", ch.rel, inter.Subject.CommonName)
		}
		if !inter.PermittedDNSDomainsCritical {
			p.add("certificates", "%s: the name constraints of the intermediate are not critical", ch.rel)
		}
		for _, n := range bpOurNames() {
			if !slices.Contains(inter.ExcludedDNSDomains, n) {
				p.add("certificates", "%s: the intermediate does not exclude %s", ch.rel, n)
			}
		}
		var all []string
		for _, r := range inter.ExcludedIPRanges {
			all = append(all, r.String())
		}
		for _, r := range []string{"0.0.0.0/0", "::/0"} {
			if !slices.Contains(all, r) {
				p.add("certificates", "%s: the intermediate does not exclude %s", ch.rel, r)
			}
		}
		// The one description of a node's leaf (tools/ostrust/nodeleaf), which the tool that asks the browsers of three systems
		// is held to by a unit test: a real leaf that differs from it makes that tool's copy a stale one.
		if got, form := nodeleaf.Describe(ch.name, c), nodeleaf.Form(); !slices.Equal(got, form) {
			p.add("certificates", "%s: the node's leaf has not the form of tools/ostrust/nodeleaf/testdata/node-leaf.txt:\n%s",
				ch.rel, strings.Join(got, "\n"))
		}
		err := bpVerify(ch.name, leaf, inter, roots[0])
		var invalid x509.CertificateInvalidError
		switch {
		case ch.rel != bpFileShop && err != nil:
			p.add("certificates", "%s: the chain does not verify under customer 1's root: %v", ch.rel, err)
		case ch.rel == bpFileShop && (!errors.As(err, &invalid) || invalid.Reason != x509.CANotAuthorizedForThisName):
			p.add("certificates", "%s: the leaf for %s must be refused by the name constraints, and Verify says: %v", ch.rel, bpShop, err)
		}
		if bpVerify(ch.name, leaf, inter, roots[1]) == nil {
			p.add("certificates", "%s: the chain verifies under customer 2's root", ch.rel)
		}
	}
	return p
}

func init() {
	s := scenario{
		Word: "blockpage",
		// `settled` waits out the hour of the default page; no-root and not-the-page read no customer's text and go before it.
		Steps: []string{"boot", "canary-start", "install-panel", "install-nodes", "authority", "tenant", "pages", "exit",
			"no-root", "not-the-page", "settled", "http", "https", "own-names", "unblock", "location-down", "page-off", "canary-end"},
		// About an hour and a half of steps, more than half of them the wait.
		Budget: 150 * time.Minute,
		Nodes:  []string{roleNode1, roleNode2},
		Files: []requiredFile{{Path: fileFacts},
			{Path: bpFileRoot1, Written: "fault/root-$i.pem"}, {Path: bpFileRoot2, Written: "fault/root-$i.pem"},
			{Path: bpFileChain1, Written: "fault/chain-$r.pem"}, {Path: bpFileChain2, Written: "fault/chain-$r.pem"},
			{Path: bpFileShop}},
	}
	s.Judge = func(l *labRun) []string {
		facts := l.d.read(fileFacts)
		return append(judgeBlockpageFacts(facts), judgeBlockpageCerts(facts, l.d.read)...)
	}
	registerScenario(s)
}
