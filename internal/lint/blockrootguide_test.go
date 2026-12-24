package lint_test

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/blockroot"
)

// The labels of the root certificate's downloads and the guide's command against the files the panel really serves (P4b 14.2). The .crt file
// is DER, and update-ca-certificates and update-ca-trust take the text form as the guide uses them, so a Linux user sent to the .crt button
// gets a root that no store trusts and no error. Mutations: Linux named on the .crt label again, or left off the .pem one, in either
// language; a command that reads a file of another name than the download's.
func TestTheRootDownloadLabelsNameOnlyTheSystemsThatTakeTheirBytes(t *testing.T) {
	root := repoRoot(t)
	der := []byte("not a certificate: Render does not parse the two forms")
	crt, err := blockroot.Render(blockroot.CRT, uuid.Nil, der)
	if err != nil {
		t.Fatal(err)
	}
	pemFile, err := blockroot.Render(blockroot.PEM, uuid.Nil, der)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(crt.Data, der) || !bytes.HasPrefix(pemFile.Data, []byte("-----BEGIN CERTIFICATE-----")) {
		t.Fatal("the two forms changed: the labels below are judged against DER for .crt and PEM for .pem")
	}
	for lang, linux := range map[string]string{"en": "Linux", "fa": "لینوکس"} {
		raw, err := os.ReadFile(filepath.Join(root, "packages", "i18n", "messages", lang, "rules.json"))
		if err != nil {
			t.Fatal(err)
		}
		var m struct {
			Options struct {
				BlockRoot struct{ Crt, Pem string } `json:"blockRoot"`
			} `json:"options"`
		}
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatal(err)
		}
		labels := m.Options.BlockRoot
		if labels.Crt == "" || strings.Contains(labels.Crt, linux) {
			t.Errorf("%s: the label of the DER file names Linux, or is gone: %q", lang, labels.Crt)
		}
		if !strings.Contains(labels.Pem, linux) {
			t.Errorf("%s: the label of the text file does not name Linux: %q", lang, labels.Pem)
		}
	}
	screen, err := os.ReadFile(filepath.Join(root, "packages", "ui", "src", "docs", "CertGuideScreen.tsx"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(screen), " -a -t C,, -n ctrlz-block -i "+pemFile.Name+"`") {
		t.Errorf("the certutil command of the guide does not read %s as text", pemFile.Name)
	}
}
