// Package blockroot turns the root certificate of an account's block page into the three files a user installs (docs/specs/
// p4b-proxy.md 10.3): DER as .crt, PEM, and the Apple profile. The hub makes the certificate; this package only formats it.
//
// It is a package of its own because the Apple profile's identifiers come from identity.AccountHash, and the route code that
// serves the files may not import the package that holds the account hash (internal/lint imports.yaml).
package blockroot

import (
	"encoding/pem"
	"errors"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Shared/identity"

	"github.com/Kup1ng/CtrlZ-Panel/internal/mobileconfig"
)

// Format is a file the panel serves.
type Format string

// The three formats of GET /block-page/certificate/{format}.
const (
	CRT          Format = "crt"
	PEM          Format = "pem"
	MobileConfig Format = "mobileconfig"
)

// File is one download: its bytes, the Content-Type and a fixed ASCII name.
type File struct {
	Data        []byte
	ContentType string
	Name        string
}

// ErrFormat is a format that is none of the three.
var ErrFormat = errors.New("blockroot: unknown format")

// Render makes the file of the format from the DER of the root of tenant.
func Render(f Format, tenant uuid.UUID, der []byte) (File, error) {
	switch f {
	case CRT:
		return File{Data: der, ContentType: "application/x-x509-ca-cert", Name: "ctrlz-block-root.crt"}, nil
	case PEM:
		return File{Data: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), ContentType: "application/x-pem-file", Name: "ctrlz-block-root.pem"}, nil
	case MobileConfig:
		res, err := mobileconfig.BuildBlockRoot(identity.AccountHash(tenant[:]), der)
		if err != nil {
			return File{}, err
		}
		return File{Data: res.Data, ContentType: "application/x-apple-aspen-config", Name: res.FileName}, nil
	}
	return File{}, ErrFormat
}
