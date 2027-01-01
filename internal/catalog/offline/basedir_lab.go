//go:build ctrlz_lab

package offline

import (
	"errors"
	"fmt"
	"os"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/base"
)

// WriteBaseDir makes dir, which must not exist, and writes a base directory into it: the input of `catalog fetch --base`, as a
// person's catalog-data is. It is compiled into lab builds only (p6-catalog 13.2 item 7): a release makes no base that no person
// wrote.
func WriteBaseDir(dir string, files base.Files) error {
	if len(files) == 0 {
		return errors.New("offline: a base with no file")
	}
	if err := os.Mkdir(dir, dirMode); err != nil {
		return fmt.Errorf("offline: the base directory: %w", err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return fmt.Errorf("offline: the base directory: %w", err)
	}
	defer root.Close()
	return writeBaseFiles(root, "", files)
}
