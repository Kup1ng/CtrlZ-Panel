package main

// The commands of the certificate guide, read from the screen that shows them (packages/ui/src/docs/CertGuideScreen.tsx),
// so a script runs the very line a user is told to run and not a copy of it that can fall behind.

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"regexp"
	"strings"
)

// guideCommand takes one command out of the source of the screen.
func guideCommand(screen []byte, what string) (string, error) {
	db := regexp.MustCompile("const NSS_DB = '([^']+)';").FindSubmatch(screen)
	if db == nil {
		return "", errors.New("guide: NSS_DB is not found")
	}
	var pattern string
	switch what {
	case "linux-add":
		pattern = "\"sudo dnf install nss-tools\", `([^`]+)`\\]"
	case "linux-remove":
		pattern = "remove: \\[`([^`]+)`\\]"
	default:
		return "", fmt.Errorf("%w: -what is linux-add or linux-remove", errUsage)
	}
	m := regexp.MustCompile(pattern).FindSubmatch(screen)
	if m == nil {
		return "", errors.New("guide: the command of " + what + " is not found")
	}
	// The template literal of the screen holds the constant and nothing else that is evaluated.
	return strings.ReplaceAll(string(m[1]), "$"+"{NSS_DB}", string(db[1])), nil
}

func cmdGuide(args []string, e env) error {
	fs := flag.NewFlagSet("guide", flag.ContinueOnError)
	screen := fs.String("screen", "", "CertGuideScreen.tsx")
	what := fs.String("what", "", "linux-add or linux-remove")
	if err := parse(fs, args, e, screen, what); err != nil {
		return err
	}
	b, err := os.ReadFile(*screen)
	if err != nil {
		return err
	}
	cmd, err := guideCommand(b, *what)
	if err != nil {
		return err
	}
	fmt.Fprintln(e.stdout, cmd)
	return nil
}
