package lint_test

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The two lab-only images (p6-ops 9.2 "as built", 11.6) are built from files that sit beside the release Dockerfile, and each
// holds a promise that nothing else would notice breaking:
//
//   - lab.Dockerfile is the release Dockerfile plus `-tags ctrlz_lab` and the label org.ctrlz.lab. If it drifted (an older
//     base digest, a missing GOTRACEBACK, another COPY), the lab would test an image that no release ships, and the VM run
//     that is meant to judge the product would judge something else. So it is compared with the release file line by
//     line, comments aside, after the one transformation.
//   - the web placeholder answers the healthcheck of docker-compose.yml through a shim named node, because release.yml cannot
//     reset that healthcheck and `host-compose.sh up` waits for it. If the healthcheck changed, the placeholder would never
//     become healthy and install step 5 would fail on the first lab run, a server-hours late.

// codeLines are the lines of a Dockerfile that are not blank or comments, each trimmed.
func codeLines(text string) []string {
	var out []string
	for _, ln := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" || strings.HasPrefix(ln, "#") {
			continue
		}
		out = append(out, ln)
	}
	return out
}

const (
	releaseBuildLine = `RUN CGO_ENABLED=0 GOFLAGS=-trimpath go build -ldflags="-s -w" -o /out/ctrlz ./cmd/ctrlz \`
	labEnvLine       = `ENV CGO_ENABLED=0`
	labBuildLine     = `RUN go build -trimpath -tags ctrlz_lab -ldflags="-s -w" -o /out/ctrlz ./cmd/ctrlz \`
	labLabelLine     = `LABEL org.ctrlz.lab=1`
)

// labDockerfileProblems says how lab differs from release by more than the build line and the label. The build line of the
// release is an environment assignment in front of a command, which internal/lint lists file by file
// (allowedEnvironmentAssignments), so the lab file spells the same two switches as an ENV and a flag.
func labDockerfileProblems(release, lab string) []string {
	var want []string
	built, scratch := 0, 0
	for _, ln := range codeLines(release) {
		switch {
		case ln == releaseBuildLine:
			built++
			want = append(want, labEnvLine, labBuildLine)
		case ln == "FROM scratch":
			scratch++
			want = append(want, ln, labLabelLine)
		default:
			want = append(want, ln)
		}
	}
	var out []string
	if built != 1 || scratch != 1 {
		out = append(out, fmt.Sprintf("the release Dockerfile has %d build lines and %d `FROM scratch` lines, and this lint knows the shape with one of each: update it with the file", built, scratch))
		return out
	}
	have := codeLines(lab)
	for i := 0; i < len(want) || i < len(have); i++ {
		switch {
		case i >= len(have):
			out = append(out, "lab.Dockerfile is missing the line: "+want[i])
			return out
		case i >= len(want):
			out = append(out, "lab.Dockerfile has a line the release Dockerfile does not give it: "+have[i])
			return out
		case want[i] != have[i]:
			out = append(out, fmt.Sprintf("lab.Dockerfile line %d is %q, the release Dockerfile gives %q", i+1, have[i], want[i]))
			return out
		}
	}
	return out
}

func TestLabDockerfileIsTheReleaseOneWithTwoLines(t *testing.T) {
	root := repoRoot(t)
	rel, err := os.ReadFile(filepath.Join(root, "deploy", "docker", "Dockerfile"))
	if err != nil {
		t.Fatal(err)
	}
	lab, err := os.ReadFile(filepath.Join(root, "deploy", "docker", "lab.Dockerfile"))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range labDockerfileProblems(string(rel), string(lab)) {
		t.Error(p)
	}
}

func TestLabDockerfileCheckCanFail(t *testing.T) {
	release := "FROM toolchain:1@sha256:aa AS build\n# a comment\n" + releaseBuildLine + "\n && mkdir /out/bin\n\nFROM scratch\nCOPY --from=build /out/bin/ /usr/local/bin/\nUSER 65532:65532\nENV GOTRACEBACK=none\nENTRYPOINT [\"/usr/local/bin/ctrlz\"]\n"
	good := "# lab header\nFROM toolchain:1@sha256:aa AS build\n" + labEnvLine + "\n" + labBuildLine + "\n && mkdir /out/bin\nFROM scratch\n" + labLabelLine + "\nCOPY --from=build /out/bin/ /usr/local/bin/\nUSER 65532:65532\nENV GOTRACEBACK=none\nENTRYPOINT [\"/usr/local/bin/ctrlz\"]\n"
	if ps := labDockerfileProblems(release, good); len(ps) != 0 {
		t.Fatalf("a good lab file: %v", ps)
	}
	for name, mut := range map[string]func(string) string{
		"no tag":                  func(s string) string { return strings.Replace(s, " -tags ctrlz_lab", "", 1) },
		"another tag":             func(s string) string { return strings.Replace(s, "-tags ctrlz_lab", "-tags ctrlz_lab,x", 1) },
		"no label":                func(s string) string { return strings.Replace(s, labLabelLine+"\n", "", 1) },
		"a label of another name": func(s string) string { return strings.Replace(s, "org.ctrlz.lab=1", "org.ctrlz.labx=1", 1) },
		"no trimpath":             func(s string) string { return strings.Replace(s, " -trimpath", "", 1) },
		"cgo left on":             func(s string) string { return strings.Replace(s, labEnvLine+"\n", "", 1) },
		"an older base":           func(s string) string { return strings.Replace(s, "sha256:aa", "sha256:bb", 1) },
		"no traceback setting":    func(s string) string { return strings.Replace(s, "ENV GOTRACEBACK=none\n", "", 1) },
		"another user":            func(s string) string { return strings.Replace(s, "USER 65532:65532", "USER 0:0", 1) },
		"an extra copy":           func(s string) string { return s + "COPY x /x\n" },
		"a shortened file":        func(s string) string { return strings.Replace(s, "ENTRYPOINT [\"/usr/local/bin/ctrlz\"]\n", "", 1) },
	} {
		if ps := labDockerfileProblems(release, mut(good)); len(ps) == 0 {
			t.Errorf("%s: a drifted lab file passed", name)
		}
	}
	// A release file whose shape this lint does not know must fail it and not pass by comparing against nothing.
	if ps := labDockerfileProblems(strings.Replace(release, "FROM scratch", "FROM busybox", 1), good); len(ps) == 0 {
		t.Error("a release file with no scratch stage passed")
	}
}

// The healthcheck the shim answers, as docker-compose.yml spells it for both web services.
const baseWebHealthcheck = `"node", "-e", "fetch('http://127.0.0.1:3000/fa/login',{redirect:'manual'}).then((r)=>process.exit(r.status===200?0:1),()=>process.exit(1))"`

// caddyInitImage is the image of the caddy-init service, the busybox the placeholder is built on. It is read by the name of the
// service and not of the image, so this file holds no reference of its own (TestEveryImageIsPinnedByDigest).
var caddyInitImage = regexp.MustCompile(`(?s)\n  caddy-init:\n.*?\n    image: ([A-Za-z0-9._/-]+:[A-Za-z0-9._-]+@sha256:[0-9a-f]{64})\n`)

// webPlaceholderProblems holds the placeholder image to the Compose file it has to be healthy under.
func webPlaceholderProblems(compose, dockerfile, shim, login string) []string {
	var out []string
	if n := strings.Count(compose, baseWebHealthcheck); n != 2 {
		out = append(out, fmt.Sprintf("docker-compose.yml has the healthcheck the web placeholder's node shim answers %d times, not 2 (web-panel and web-admin): change deploy/docker/web-placeholder/node and this lint with it", n))
	}
	m := caddyInitImage.FindStringSubmatch(compose)
	if m == nil {
		out = append(out, "docker-compose.yml has no pinned image of caddy-init to compare the web placeholder with")
	} else if lines := codeLines(dockerfile); len(lines) == 0 || lines[0] != "FROM "+m[1] {
		out = append(out, "web-placeholder.Dockerfile does not start with FROM "+m[1]+" (the busybox of caddy-init): the lab would load a second busybox archive")
	}
	has := func(line string) bool {
		for _, ln := range codeLines(dockerfile) {
			if ln == line {
				return true
			}
		}
		return false
	}
	for _, line := range []string{
		"LABEL org.ctrlz.lab=1",
		"COPY --chmod=0644 deploy/compose/web-placeholder/index.html /www/index.html",
		"COPY --chmod=0644 deploy/docker/web-placeholder/login.html /www/fa/login",
		"COPY --chmod=0755 deploy/docker/web-placeholder/node /usr/local/bin/node",
		"USER 65532:65532",
		`CMD ["httpd", "-f", "-p", "3000", "-h", "/www"]`,
	} {
		if !has(line) {
			out = append(out, "web-placeholder.Dockerfile has no line "+line)
		}
	}
	lines := codeLines(shim)
	if !strings.HasPrefix(shim, "#!/bin/sh\n") || len(lines) == 0 || lines[len(lines)-1] != "exec wget -q -O /dev/null http://127.0.0.1:3000/fa/login" {
		out = append(out, "the node shim is not a /bin/sh script whose last line is the wget of http://127.0.0.1:3000/fa/login: busybox has no node, and a shim that returns 0 always would make a dead page healthy")
	}
	for _, l := range lines {
		if strings.Contains(l, "|| true") || strings.HasPrefix(l, "exit 0") || strings.Contains(l, "; true") {
			out = append(out, "the node shim has a line that hides a failed wget: "+l)
		}
	}
	if !strings.Contains(login, "<html") {
		out = append(out, "the page served at /fa/login is empty")
	}
	return out
}

func TestWebPlaceholderAnswersTheBaseHealthcheck(t *testing.T) {
	root := repoRoot(t)
	read := func(parts ...string) string {
		b, err := os.ReadFile(filepath.Join(append([]string{root}, parts...)...))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	for _, p := range webPlaceholderProblems(read("deploy", "compose", "docker-compose.yml"), read("deploy", "docker", "web-placeholder.Dockerfile"),
		read("deploy", "docker", "web-placeholder", "node"), read("deploy", "docker", "web-placeholder", "login.html")) {
		t.Error(p)
	}
	// The index page is copied from CI's static override, so it has to be there.
	if _, err := os.Stat(filepath.Join(root, "deploy", "compose", "web-placeholder", "index.html")); err != nil {
		t.Error(err)
	}
}

func TestWebPlaceholderCheckCanFail(t *testing.T) {
	pin := "base:1@sha256:" + strings.Repeat("a", 64)
	compose := "services:\n  caddy-init:\n    restart: no\n    image: " + pin + "\n    user: 0\n  web-panel:\n    healthcheck:\n      test: [\"CMD\", " + baseWebHealthcheck + "]\n  web-admin:\n    healthcheck:\n      test: [\"CMD\", " + baseWebHealthcheck + "]\n"
	docker := "FROM " + pin + "\nLABEL org.ctrlz.lab=1\nCOPY --chmod=0644 deploy/compose/web-placeholder/index.html /www/index.html\nCOPY --chmod=0644 deploy/docker/web-placeholder/login.html /www/fa/login\nCOPY --chmod=0755 deploy/docker/web-placeholder/node /usr/local/bin/node\nUSER 65532:65532\nEXPOSE 3000\nCMD [\"httpd\", \"-f\", \"-p\", \"3000\", \"-h\", \"/www\"]\n"
	shim := "#!/bin/sh\n# why\nexec wget -q -O /dev/null http://127.0.0.1:3000/fa/login\n"
	login := "<!doctype html>\n<html></html>\n"
	if ps := webPlaceholderProblems(compose, docker, shim, login); len(ps) != 0 {
		t.Fatalf("a good placeholder: %v", ps)
	}
	type in struct{ compose, docker, shim, login string }
	for name, mut := range map[string]func(in) in{
		"a healthcheck changed in the base file": func(i in) in { i.compose = strings.Replace(i.compose, ":3000/fa/login", ":3000/healthz", 1); return i },
		"only one service has it":                func(i in) in { i.compose = strings.Replace(i.compose, baseWebHealthcheck, "\"true\"", 1); return i },
		"another busybox": func(i in) in {
			i.docker = strings.Replace(i.docker, strings.Repeat("a", 64), strings.Repeat("b", 64), 1)
			return i
		},
		"no label":                      func(i in) in { i.docker = strings.Replace(i.docker, "LABEL org.ctrlz.lab=1\n", "", 1); return i },
		"a shim that is not executable": func(i in) in { i.docker = strings.Replace(i.docker, "--chmod=0755", "--chmod=0644", 1); return i },
		"root":                          func(i in) in { i.docker = strings.Replace(i.docker, "USER 65532:65532", "USER 0", 1); return i },
		"another port":                  func(i in) in { i.docker = strings.Replace(i.docker, `"3000"`, `"8080"`, 1); return i },
		"a shim that asks another page": func(i in) in { i.shim = strings.Replace(i.shim, "/fa/login", "/", 1); return i },
		"a shim that never fails":       func(i in) in { i.shim += "exit 0\n"; return i },
		"a wget that is forgiven":       func(i in) in { i.shim = strings.Replace(i.shim, "exec wget", "wget", 1) + "true\n"; return i },
		"no login page":                 func(i in) in { i.login = ""; return i },
	} {
		m := mut(in{compose, docker, shim, login})
		if ps := webPlaceholderProblems(m.compose, m.docker, m.shim, m.login); len(ps) == 0 {
			t.Errorf("%s: a broken placeholder passed", name)
		}
	}
}
