//go:build !ctrlz_lab

package main

import (
	"context"
	"errors"
	"io"
	"time"
)

// catalogFixture is the twin of catalog_lab.go. A release build writes no fixture catalogue: the lists of a release come from `catalog fetch`
// and from nothing else, and the fixture registry is not compiled in (internal/catalog/source/release.go).
func catalogFixture(context.Context, []string, io.Writer, time.Time) error {
	return errors.New("catalog fixture needs a lab build of ctrlz-release (the ctrlz_lab tag)")
}
