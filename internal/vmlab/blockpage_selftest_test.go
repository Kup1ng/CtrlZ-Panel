package vmlab

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubblock"
	"github.com/Kup1ng/CtrlZ-Panel/tools/ostrust/nodeleaf"
)

const (
	bpName1 = "bpc0123456789ab.vmlab-page1.com"
	bpName2 = "bpcba9876543210.vmlab-page1.com"
)

// bpFactsText is facts.tsv of a good run, with what change makes of a row.
func bpFactsText(change func(f secFact, value string) []string) string {
	var b strings.Builder
	for i, f := range blockpageFacts() {
		values := []string{f.Want.good}
		if change != nil {
			values = change(f, f.Want.good)
		}
		for _, v := range values {
			fmt.Fprintf(&b, "%s\t1\t%s\t%s\t%d\n", f.Case, f.Fact, v, demoStart+int64(i))
		}
	}
	return b.String()
}

// Every row of the table, left out, read wrong, unread or read twice, is red by its name. Catches: a rule that accepts
// anything, and a row the judge looks up under another case than it names.
func TestBlockpageEachFactIsNeededAndJudged(t *testing.T) {
	if got := judgeBlockpageFacts(bpFactsText(nil)); len(got) != 0 {
		t.Fatalf("the facts of a good run were refused:\n%s", strings.Join(got, "\n"))
	}
	seen := map[string]bool{}
	for _, f := range blockpageFacts() {
		if seen[f.Case+"/"+f.Fact] {
			t.Errorf("%s/%s is in the table twice", f.Case, f.Fact)
		}
		seen[f.Case+"/"+f.Fact] = true
		if !f.Want.ok(f.Want.good) || f.Want.ok(f.Want.bad) {
			t.Errorf("%s/%s: the rule takes %q as %v and %q as %v", f.Case, f.Fact, f.Want.good, f.Want.ok(f.Want.good), f.Want.bad, f.Want.ok(f.Want.bad))
		}
		for name, values := range map[string][]string{"missing": nil, "wrong": {f.Want.bad}, "unread": {"unread"}, "twice": {f.Want.good, f.Want.good}} {
			got := judgeBlockpageFacts(bpFactsText(func(g secFact, good string) []string {
				if g.Case == f.Case && g.Fact == f.Fact {
					return values
				}
				return []string{good}
			}))
			if len(got) != 1 || !strings.Contains(got[0], f.Fact) {
				t.Errorf("%s/%s %s: the verdict was %q", f.Case, f.Fact, name, got)
			}
		}
	}
}

// bpBreak is what one run differs in from a good one; the zero value is a good run.
type bpBreak struct {
	excluded []string                         // the names the intermediate is asked to exclude, in place of the hub's
	root     func(*x509.Certificate)          // an edit of customer 1's root, which is then one of the test's own
	inter    func(*x509.Certificate)          // an edit of the intermediate, which a root of the test then signs
	twin     bool                             // customer 2's root is a second one over the name and key of customer 1's
	leaf     func(name string) nodeleaf.Shape // the shape of the leaf, in place of a node's
	files    func(files map[string]string)
}

// bpAccount is one account's chain as a test made it.
type bpAccount struct {
	root, inter *x509.Certificate
	key         *ecdsa.PrivateKey // the intermediate's
	twin        *x509.Certificate // another root over the same name and key; nil where the hub made the root
}

func bpPEM(der ...[]byte) string {
	var b strings.Builder
	for _, d := range der {
		b.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: d}))
	}
	return b.String()
}

// bpMust is for the certificates the tests make themselves, where an error is a broken test and not a finding.
func bpMust[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// bpIssue makes an account's root and intermediate with the hub's own code, so the good run is judged against what the panel
// signs and not against a copy of it. Where br edits a certificate, a root of the test signs the hub's intermediate again.
func bpIssue(t *testing.T, excluded []string, br bpBreak) bpAccount {
	t.Helper()
	auth := bpMust(hubblock.New(bytes.Repeat([]byte{7}, 32)))
	tenant := uuid.New()
	now := time.Now()
	r := bpMust(auth.IssueRoot(tenant, now))
	im := bpMust(auth.IssueIntermediate(tenant, r.DER, excluded, now))
	hub := bpAccount{root: bpMust(x509.ParseCertificate(r.DER)), inter: bpMust(x509.ParseCertificate(im.DER)), key: im.Key}
	if br.root == nil && br.inter == nil && !br.twin {
		return hub
	}
	rootKey := bpMust(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	mintRoot := func(serial int64) *x509.Certificate {
		rt := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "Ctrl Z Block Page 0a1b2c3d"},
			NotBefore: now.Add(-time.Hour), NotAfter: now.Add(1000 * time.Hour), KeyUsage: x509.KeyUsageCertSign,
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true, IsCA: true, MaxPathLen: 1}
		if br.root != nil {
			br.root(rt)
		}
		return bpMust(x509.ParseCertificate(bpMust(x509.CreateCertificate(rand.Reader, rt, rt, &rootKey.PublicKey, rootKey))))
	}
	out := bpAccount{root: mintRoot(7), twin: mintRoot(8), key: im.Key}
	it := *hub.inter
	it.AuthorityKeyId = nil
	if br.inter != nil {
		br.inter(&it)
	}
	out.inter = bpMust(x509.ParseCertificate(bpMust(x509.CreateCertificate(rand.Reader, &it, out.root, &im.Key.PublicKey, rootKey))))
	return out
}

// bpLogFiles are the facts and certificates of a run, by their path in the log directory.
func bpLogFiles(t *testing.T, br bpBreak) map[string]string {
	t.Helper()
	excluded := br.excluded
	if excluded == nil {
		excluded = []string{"dns.lab.test", "panel.lab.test", "admin.lab.test", "verify.lab.test"}
	}
	shape := br.leaf
	if shape == nil {
		shape = nodeleaf.Named
	}
	one := bpIssue(t, excluded, br)
	root1, root2 := one.root, one.twin
	if !br.twin {
		root2 = bpIssue(t, excluded, bpBreak{}).root
	}
	chain := func(name string) string {
		leafKey := bpMust(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
		c := bpMust(nodeleaf.Mint(shape(name), time.Now(), one.inter, one.key, leafKey))
		return bpPEM(c.Certificate...)
	}
	fp := func(c *x509.Certificate) string {
		sum := sha256.Sum256(c.Raw)
		return hex.EncodeToString(sum[:])
	}
	real := map[string]string{"pages/fingerprint-1": fp(root1), "pages/fingerprint-2": fp(root2), "https/name-node1": bpName1, "https/name-node2": bpName2}
	files := map[string]string{
		fileFacts: bpFactsText(func(f secFact, good string) []string {
			if v, ok := real[f.Case+"/"+f.Fact]; ok {
				return []string{v}
			}
			return []string{good}
		}),
		bpFileRoot1: bpPEM(root1.Raw), bpFileRoot2: bpPEM(root2.Raw),
		bpFileChain1: chain(bpName1), bpFileChain2: chain(bpName2), bpFileShop: chain(bpShop),
	}
	if br.files != nil {
		br.files(files)
	}
	return files
}

func bpCertVerdict(files map[string]string) string {
	return strings.Join(judgeBlockpageCerts(files[fileFacts], func(rel string) string { return files[rel] }), "\n")
}

// A run that behaved passes the whole judge: the table and the certificates the hub's and the node's form make.
func TestBlockpageVerdictOfAGoodRun(t *testing.T) {
	s := scenarios["blockpage"]
	dir := writeScenarioLab(t, s)
	for rel, text := range bpLogFiles(t, bpBreak{}) {
		if err := os.WriteFile(filepath.Join(dir, filepath.FromSlash(rel)), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if got := judgeDemo(dir, s); got != "" {
		t.Fatalf("a good run was refused:\n%s", got)
	}
}

// Each way the certificates can be wrong is red by its own words. Catches: a judge that reads a chain without checking who
// signed it, that accepts any constraints, or that no longer holds a real leaf to the description the browser tool uses.
func TestBlockpageCertificatesAreJudged(t *testing.T) {
	firstOf := func(text string) string {
		b, _ := pem.Decode([]byte(text))
		return string(pem.EncodeToMemory(b))
	}
	unchanged := func(*x509.Certificate) {}
	// The cases below that edit a certificate are judged on the test's own root: unedited it must pass, or a red verdict of
	// theirs would say nothing about the edit.
	if got := bpCertVerdict(bpLogFiles(t, bpBreak{inter: unchanged})); got != "" {
		t.Fatalf("a chain of the test's own root with nothing changed was refused:\n%s", got)
	}
	// Each of our names on its own: a judge whose list lost one would pass the panel a certificate that may sign it.
	for _, n := range bpOurNames() {
		got := bpCertVerdict(bpLogFiles(t, bpBreak{inter: func(c *x509.Certificate) {
			c.ExcludedDNSDomains = slices.DeleteFunc(slices.Clone(c.ExcludedDNSDomains), func(e string) bool { return e == n })
		}}))
		if !strings.Contains(got+"\n", "does not exclude "+n+"\n") {
			t.Errorf("an intermediate that does not exclude %s: the verdict was %q", n, got)
		}
	}
	for name, c := range map[string]struct {
		br   bpBreak
		want string
	}{
		"a root of another name": {bpBreak{root: func(c *x509.Certificate) { c.Subject = pkix.Name{CommonName: "Other Root"} }},
			"is no block page root"},
		// Go refuses a path length on a certificate that is no CA.
		"a root that is no CA":            {bpBreak{root: func(c *x509.Certificate) { c.IsCA, c.MaxPathLen = false, 0 }}, "is no block page root"},
		"a second root that signs it too": {bpBreak{twin: true}, "is signed by customer 2's root too"},
		"a second root it verifies under": {bpBreak{twin: true}, "the chain verifies under customer 2's root"},
		"two certificates for one root": {bpBreak{files: func(f map[string]string) { f[bpFileRoot1] += f[bpFileRoot1] }},
			"holds 2 certificates, want 1"},
		"a root that is no certificate": {bpBreak{files: func(f map[string]string) { f[bpFileRoot1] = bpPEM([]byte("not one")) }},
			"holds a block that is no certificate"},
		"a leaf beside another intermediate": {bpBreak{files: func(f map[string]string) {
			other := bpLogFiles(t, bpBreak{})[bpFileChain1]
			f[bpFileChain1] = firstOf(other) + strings.TrimPrefix(f[bpFileChain1], firstOf(f[bpFileChain1]))
		}}, "the leaf is not signed by the intermediate beside it"},
		// The leaf of a page name, visited as the shop name, is refused for its name and not by the constraints.
		"a shop leaf refused for another reason": {bpBreak{files: func(f map[string]string) { f[bpFileShop] = f[bpFileChain1] }},
			"must be refused by the name constraints"},
		"the roots exchanged": {bpBreak{files: func(f map[string]string) { f[bpFileRoot1], f[bpFileRoot2] = f[bpFileRoot2], f[bpFileRoot1] }},
			"is not the root whose fingerprint"},
		"one root for both": {bpBreak{files: func(f map[string]string) { f[bpFileRoot2] = f[bpFileRoot1] }}, "both customers have one root"},
		"the panel's name is not excluded": {bpBreak{excluded: []string{"dns.lab.test", "admin.lab.test", "verify.lab.test"}},
			"does not exclude panel.lab.test"},
		"the shop name is not excluded": {bpBreak{excluded: []string{"elsewhere.example.org"}}, "must be refused by the name constraints"},
		"constraints that are not critical": {bpBreak{inter: func(c *x509.Certificate) { c.PermittedDNSDomainsCritical = false }},
			"are not critical"},
		"no address is excluded": {bpBreak{inter: func(c *x509.Certificate) { c.ExcludedIPRanges = nil }}, "does not exclude 0.0.0.0/0"},
		"IPv6 is not excluded": {bpBreak{inter: func(c *x509.Certificate) { c.ExcludedIPRanges = c.ExcludedIPRanges[:1] }},
			"does not exclude ::/0"},
		"an intermediate of another name": {bpBreak{inter: func(c *x509.Certificate) { c.RawSubject, c.Subject = nil, pkix.Name{CommonName: "Other CA"} }},
			"no intermediate of the panel"},
		"a leaf with an address too": {bpBreak{leaf: func(n string) nodeleaf.Shape {
			s := nodeleaf.Named(n)
			s.IPs = []net.IP{net.IPv4(192, 0, 2, 1)}
			return s
		}}, "has not the form"},
		"a leaf for another name": {bpBreak{leaf: func(string) nodeleaf.Shape { return nodeleaf.Named("other.vmlab-page1.com") }},
			"the chain does not verify under customer 1's root"},
		"a chain without its intermediate": {bpBreak{files: func(f map[string]string) { f[bpFileChain1] = firstOf(f[bpFileChain1]) }},
			"holds 1 certificates, want 2"},
		"an empty chain": {bpBreak{files: func(f map[string]string) { f[bpFileChain2] = "" }}, "holds 0 certificates, want 2"},
		"a chain under no root of the account": {bpBreak{files: func(f map[string]string) {
			f[bpFileChain2] = bpLogFiles(t, bpBreak{})[bpFileChain2]
		}}, "is not signed by customer 1's root"},
	} {
		if got := bpCertVerdict(bpLogFiles(t, c.br)); !strings.Contains(got, c.want) {
			t.Errorf("%s: the verdict was %q, want %q", name, got, c.want)
		}
	}
}

var (
	reBPCall = regexp.MustCompile(`\bbp_(fact|reading) ([a-z-]+) (?:"([^"]+)"|([a-z0-9-]+))`)
	// The variables a fact's name is built from in the step file, and every value each one takes.
	bpVars = map[string][]string{"$i": {"1", "2"}, "$r": {"node1", "node2"}, "$k": {"panel", "admin", "claim", "zone"}}
)

// bpWritten are the facts the step file writes, as CASE/FACT.
func bpWritten(script string) []string {
	out := map[string]bool{}
	for _, m := range reBPCall.FindAllStringSubmatch(code(script), -1) {
		names := []string{m[3] + m[4]}
		for v, values := range bpVars {
			if strings.Contains(names[0], v) {
				var expanded []string
				for _, value := range values {
					expanded = append(expanded, strings.ReplaceAll(names[0], v, value))
				}
				names = expanded
				break
			}
		}
		for _, n := range names {
			if m[1] == "fact" {
				out[m[2]+"/"+n] = true
				continue
			}
			for _, part := range []string{"name", "title", "message", "other"} {
				out[m[2]+"/"+n+"-"+part] = true
			}
		}
	}
	return sortedKeys(out)
}

// The step file writes the facts of the table and no others. Catches: a fact the judge asks for that no line writes, or one a
// step writes and nothing judges: both would show only after an hour and a half on the virtual machines.
func TestBlockpageStepsWriteTheFactsOfTheTable(t *testing.T) {
	var table []string
	for _, f := range blockpageFacts() {
		table = append(table, f.Case+"/"+f.Fact)
	}
	slices.Sort(table)
	written := bpWritten(readScript(t, "steps-blockpage.sh"))
	for _, f := range table {
		if !slices.Contains(written, f) {
			t.Errorf("%s is in the table and no line of the step file writes it", f)
		}
	}
	for _, f := range written {
		if !slices.Contains(table, f) {
			t.Errorf("%s is written by the step file and the table does not hold it", f)
		}
	}
}

// Every call of bp_api and bp_ok in the step file is one TestEveryRequestOfTheLabIsOneTheAPITakes reads. Catches: a call
// form its pattern cannot see, such as a customer given as "${i}", whose wrong path would show after an hour of a lab run.
func TestBlockpageRequestsAreHeldToTheAPI(t *testing.T) {
	use := regexp.MustCompile(`\bbp_(?:api|ok)\b(\(\))?`)
	calls := 0
	for _, l := range strings.Split(code(readScript(t, "steps-blockpage.sh")), "\n") {
		uses := 0
		for _, m := range use.FindAllStringSubmatch(l, -1) {
			if m[1] == "" { // not the definition
				uses++
			}
		}
		read := 0
		for _, m := range labCall.FindAllString(labLine(l), -1) {
			if strings.HasPrefix(m, "bp_") {
				read++
			}
		}
		if uses != read {
			t.Errorf("the API check reads %d of the %d requests of: %s", read, uses, strings.TrimSpace(l))
		}
		calls += uses
	}
	if calls == 0 {
		t.Error("no request of bp_api or bp_ok was found")
	}
}

// bp_cert says `no` only of a connection that was made. Catches: a dead node or a closed port read as "no certificate",
// which the judge would take for a passing answer.
func TestBlockpageCertReadingTellsNoCertificateFromNoConnection(t *testing.T) {
	served := httptest.NewTLSServer(http.NotFoundHandler())
	defer served.Close()
	closing := bpMust(net.Listen("tcp", "127.0.0.1:0"))
	defer closing.Close()
	go func() {
		for {
			c, err := closing.Accept()
			if err != nil {
				return
			}
			// The hello is read first, so the close is an end of the stream and not a reset before the connect is done.
			_, _ = c.Read(make([]byte, 4096))
			_ = c.Close()
		}
	}()
	dead := bpMust(net.Listen("tcp", "127.0.0.1:0"))
	_, deadPort, _ := net.SplitHostPort(dead.Addr().String())
	_ = dead.Close()
	_, servedPort, _ := net.SplitHostPort(served.Listener.Addr().String())
	_, closingPort, _ := net.SplitHostPort(closing.Addr().String())
	for port, want := range map[string]string{servedPort: "yes", closingPort: "no", deadPort: "unread"} {
		out, _, _ := runBash(t, `eval "$(sed -n '/^bp_talk() {$/,/^}$/p;/^bp_cert() {$/,/^}$/p' "$LABDIR/steps-blockpage.sh")"
bp_cert page.example.test 127.0.0.1`, "BP_TLS_PORT="+port)
		if got := strings.TrimSpace(out); got != want {
			t.Errorf("port %s: bp_cert read %q, want %q", port, got, want)
		}
	}
}

// The root is installed with the line the certificate guide shows, read from the screen. Catches: a screen that changed so
// that the reading finds nothing, or a reading that takes another system's line and runs it all the same.
func TestBlockpageReadsTheGuidesLine(t *testing.T) {
	screen := filepath.Join("..", "..", "packages", "ui", "src", "docs", "CertGuideScreen.tsx")
	real, err := os.ReadFile(screen)
	if err != nil {
		t.Fatal(err)
	}
	read := func(text string) (string, bool) {
		file := filepath.ToSlash(filepath.Join(t.TempDir(), "screen.tsx"))
		if err := os.WriteFile(file, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
		out, _, _ := runBash(t, `log() { :; }
eval "$(sed -n '/^bp_guide_db()/p;/^bp_guide_line() {$/,/^}$/p' "$LABDIR/steps-blockpage.sh")"
if line=$(bp_guide_line "$SCREEN"); then printf 'line: %s\n' "$line"; else echo refused; fi`, "SCREEN="+file)
		line, ok := strings.CutPrefix(strings.TrimSpace(out), "line: ")
		return line, ok
	}
	line, ok := read(string(real))
	if !ok || !strings.HasPrefix(line, `D="$HOME/.pki/nssdb"; `) ||
		!strings.HasSuffix(line, `certutil -d "sql:$D" -A -a -t C,, -n ctrlz-block -i ctrlz-block-root.pem`) {
		t.Fatalf("the guide's line was read as %q (%v)", line, ok)
	}
	for name, text := range map[string]string{
		"the trust flags changed":      strings.ReplaceAll(string(real), " -t C,, ", " -t P,, "),
		"the database line is renamed": strings.Replace(string(real), "const NSS_DB = ", "const DB = ", 1),
		"the Fedora step is gone":      strings.Replace(string(real), `"sudo dnf install nss-tools"`, `"sudo dnf install other"`, 1),
		"the file has another name":    strings.ReplaceAll(string(real), "ctrlz-block-root.pem", "root.pem"),
	} {
		if text == string(real) {
			t.Fatalf("%s: the screen holds nothing to change", name)
		}
		if got, ok := read(text); ok {
			t.Errorf("%s: a line was still read: %q", name, got)
		}
	}
}
