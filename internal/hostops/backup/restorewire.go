package backup

import "github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"

// CatalogWriter is the catalog writer of this host for the restore, which writes its `restore` line through the same lock and signer as a
// backup run (p7-admin-ops 9.7 Audit). It is a method of its own so the restore package, which backup imports, needs no unexported name.
func (e *Env) CatalogWriter() (*catalog.Writer, error) { return e.writer() }
