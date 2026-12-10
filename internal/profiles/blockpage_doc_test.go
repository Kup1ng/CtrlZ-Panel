package profiles_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"image"
	"image/png"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/profiles"
)

// The version-2 document and its block page (docs/specs/p4b-proxy.md 10.5). None of these opens a database.

func TestADocumentWithABlockPageEncodesCanonicallyAndDecodesAgain(t *testing.T) {
	d := profiles.Document{Format: profiles.DocFormat, Version: profiles.DocVersion, Name: "P", Kind: "custom",
		BlockPage: &profiles.DocBlockPage{Title: "Blocked", Message: "line one\nline two", UnblockMode: "custom", UnblockURL: "https://help.example.net/x", Logo: "QUJD"}}
	raw := d.Encode()
	want := `"options":{},"block_page":{"title":"Blocked","message":"line one\nline two","unblock_mode":"custom","unblock_url":"https://help.example.net/x","logo":"QUJD"}}`
	if !bytes.HasSuffix(raw, []byte(want)) {
		t.Fatalf("the block page is not where the canonical form puts it: %s", raw)
	}
	if !bytes.Contains(raw, []byte(`"version":2`)) {
		t.Fatalf("an export is version 2: %s", raw)
	}
	back, err := profiles.DecodeDocument(raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	if back.BlockPage == nil || back.BlockPage.Title != "Blocked" || back.BlockPage.Message != "line one\nline two" || back.BlockPage.UnblockURL != "https://help.example.net/x" {
		t.Fatalf("decoded block page: %+v", back.BlockPage)
	}
	if !bytes.Equal(back.Encode(), raw) {
		t.Fatalf("decode then encode changed the bytes")
	}
}

func TestAVersionOneFileReadsAndHasNoBlockPage(t *testing.T) {
	d, err := profiles.DecodeDocument([]byte(`{"format":"ctrlz-profile","version":1,"kind":"custom","name":"Old"}`), nil)
	if err != nil || d.BlockPage != nil || d.Version != 1 {
		t.Fatalf("a version-1 file: %v %+v", err, d)
	}
	_, err = profiles.DecodeDocument([]byte(`{"format":"ctrlz-profile","version":1,"kind":"custom","name":"Old","block_page":{"unblock_mode":"none"}}`), nil)
	var pe *profiles.Error
	if !errors.As(err, &pe) || pe.Kind != profiles.KindValidation || len(pe.Fields) != 1 || pe.Fields[0].Name != "/block_page" || pe.Fields[0].Code != profiles.CodeUnknownMember {
		t.Fatalf("block_page in a version-1 file: %v", err)
	}
	if _, err := profiles.DecodeDocument([]byte(`{"format":"ctrlz-profile","version":3,"kind":"custom"}`), nil); err == nil {
		t.Fatalf("version 3 was read")
	}
}

// The rules document keeps its version: a rules file of version 2 is not a thing.
func TestTheRulesDocumentStaysAtVersionOne(t *testing.T) {
	out := profiles.RulesDocument{Format: profiles.RulesFormat, Version: profiles.RulesDocVersion}.Encode()
	if !bytes.Contains(out, []byte(`"version":1`)) {
		t.Fatalf("a rules export: %s", out)
	}
	if _, err := profiles.DecodeRulesDocument([]byte(`{"format":"ctrlz-rules","version":2,"rules":[]}`), nil); err == nil {
		t.Fatalf("a rules file of version 2 was read")
	}
	if _, err := profiles.DecodeRulesDocument(out, nil); err != nil {
		t.Fatalf("a rules export does not read back: %v", err)
	}
}

func TestPrepareLogoNormalizesBeforeAnyTransaction(t *testing.T) {
	var img bytes.Buffer
	if err := png.Encode(&img, image.NewRGBA(image.Rect(0, 0, 4, 4))); err != nil {
		t.Fatal(err)
	}
	d := profiles.Document{BlockPage: &profiles.DocBlockPage{UnblockMode: "none", Logo: base64.StdEncoding.EncodeToString(img.Bytes())}}
	if err := d.PrepareLogo(context.Background()); err != nil {
		t.Fatal(err)
	}
	// A document with no logo costs nothing and is not an error.
	if err := (&profiles.Document{}).PrepareLogo(context.Background()); err != nil {
		t.Fatal(err)
	}
	for name, logo := range map[string]string{"not base64": "!!!", "not an image": base64.StdEncoding.EncodeToString([]byte("hello"))} {
		bad := profiles.Document{BlockPage: &profiles.DocBlockPage{UnblockMode: "none", Logo: logo}}
		err := bad.PrepareLogo(context.Background())
		var pe *profiles.Error
		if !errors.As(err, &pe) || len(pe.Fields) != 1 || pe.Fields[0].Name != "/block_page/logo" || pe.Fields[0].Code != profiles.CodeInvalid {
			t.Errorf("%s: %v", name, err)
		}
	}
}
