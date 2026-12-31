package main

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

type guideTab struct {
	Steps  map[string]string
	Remove string
}

// guideTabs are the tabs of the certificate guide in one language.
func guideTabs(t *testing.T, lang string) map[string]guideTab {
	t.Helper()
	var messages struct {
		CertGuide struct {
			OS map[string]guideTab `json:"os"`
		} `json:"certGuide"`
	}
	if err := json.Unmarshal([]byte(readFile(t, "../../packages/i18n/messages/"+lang+"/rules.json")), &messages); err != nil {
		t.Fatal(err)
	}
	return messages.CertGuide.OS
}

// The store an older Linux tab named for Ubuntu, which linux.sh still uses to ask OpenSSL's clients.
const (
	ubuntuAnchor = "/usr/local/share/ca-certificates/ctrlz-block.crt"
	fedoraAnchor = "/etc/pki/ca-trust/source/anchors/ctrlz-block.pem"
)

// The scripts do what the guide says, read from the guide. Mutations: the guide's add or remove line changed so that it is
// no longer found; the removal for a root in Ubuntu's store changed with linux.sh left behind.
func TestTheScriptsFollowTheGuide(t *testing.T) {
	screen := []byte(readFile(t, "../../packages/ui/src/docs/CertGuideScreen.tsx"))
	add, err := guideCommand(screen, "linux-add")
	if err != nil {
		t.Fatal(err)
	}
	remove, err := guideCommand(screen, "linux-remove")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(add, "-A -a -t C,, -n ctrlz-block -i ctrlz-block-root.pem") || !strings.HasSuffix(remove, "-D -n ctrlz-block") ||
		strings.Contains(add+remove, "$"+"{") {
		t.Errorf("not the guide's lines:\n%s\n%s", add, remove)
	}
	if _, err := guideCommand(screen, "windows"); err == nil {
		t.Error("a command for a system that has none")
	}
	sh := readFile(t, "linux.sh")
	if !strings.Contains(sh, "\nANCHOR="+ubuntuAnchor+"\n") || !strings.Contains(sh, "update-ca-certificates") {
		t.Error("linux.sh does not remove from where the guide says")
	}
}

// Linux's store is read by command line tools, and curl there takes forged leaves that no name constraint covers (p4b-proxy
// 10.3), so no step puts an account's root into it; who did it on an older text is told how to take it out. Mutations: the
// system store back among the steps or the commands of either language; the removal of one of the two distributions gone.
func TestTheLinuxGuideLeavesTheSystemStoreAlone(t *testing.T) {
	marks := []string{"update-ca", "ca-certificates/", "ca-trust", "trust anchor"}
	for _, lang := range []string{"en", "fa"} {
		linux := guideTabs(t, lang)["linux"]
		if len(linux.Steps) == 0 {
			t.Fatalf("%s: no Linux steps", lang)
		}
		for key, step := range linux.Steps {
			for _, mark := range marks {
				if strings.Contains(step, mark) {
					t.Errorf("%s: step %s puts the root into the system's store: %q", lang, key, step)
				}
			}
		}
		for _, want := range []string{ubuntuAnchor, "sudo update-ca-certificates", fedoraAnchor, "sudo update-ca-trust"} {
			if !strings.Contains(linux.Remove, want) {
				t.Errorf("%s: the Linux removal does not name %s", lang, want)
			}
		}
	}
	screen := readFile(t, "../../packages/ui/src/docs/CertGuideScreen.tsx")
	for _, mark := range marks {
		if strings.Contains(screen, mark) {
			t.Errorf("a command of the guide holds %q", mark)
		}
	}
}

// Deleting a certificate on a Mac leaves its "Always Trust" setting behind: after it, curl, nscurl and Safari still opened
// a page whose server sends the root (run 51621699353 of this check). So the removal sets the trust back first.
// Mutations: the trust step gone, or told after the deletion, in either language.
func TestTheMacRemovalTakesTheTrustBackBeforeItDeletes(t *testing.T) {
	for lang, deletion := range map[string]string{"en": "delete", "fa": "حذف"} {
		remove := strings.ToLower(guideTabs(t, lang)["macos"].Remove)
		last := -1
		// The buttons as the Mac shows them, in the order they are pressed, and then the deletion.
		for _, want := range []string{"keychain access", "trust", "when using this certificate", "use system defaults", deletion} {
			at := strings.Index(remove, want)
			if at <= last {
				t.Errorf("%s: the macOS removal does not tell %q after what comes before it: %q", lang, want, remove)
				break
			}
			last = at
		}
	}
}

// The script removes as the guide says, and no call that changes trust can wait for a dialog for ever. Mutations: the
// deletion moved above the trust step, or the trust step gone; a `security` call run without its time limit.
func TestTheMacScriptRemovesAsTheGuideSays(t *testing.T) {
	sh := readFile(t, "macos.sh")
	trust := strings.Index(sh, "\nstep remove-trust trust_tool add-trusted-cert -d -r unspecified ")
	deletion := strings.Index(sh, "\nstep remove trust_tool delete-certificate ")
	if trust < 0 || deletion < trust {
		t.Error("macos.sh does not take the trust setting back before it deletes the certificate")
	}
	if strings.Contains(sh, "sudo security") {
		t.Error("macos.sh runs security as root without a time limit")
	}
}

// The Windows wizard offers two stores and each has a console of its own: certmgr.msc cannot delete a root of the Local
// Machine. Mutation: the removal of either language naming one console alone again.
func TestTheWindowsRemovalNamesTheConsoleOfEachStore(t *testing.T) {
	for _, lang := range []string{"en", "fa"} {
		windows := guideTabs(t, lang)["windows"]
		if !strings.Contains(windows.Steps["s3"], "Local Machine") || !strings.Contains(windows.Steps["s3"], "Current User") {
			t.Fatalf("%s: the step that chooses the store changed, look at the removal: %q", lang, windows.Steps["s3"])
		}
		for _, console := range []string{"certlm.msc", "certmgr.msc"} {
			if !strings.Contains(windows.Remove, console) {
				t.Errorf("%s: the Windows removal does not name %s: %q", lang, console, windows.Remove)
			}
		}
	}
}
