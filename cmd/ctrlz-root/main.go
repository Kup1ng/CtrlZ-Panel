// Command ctrlz-root is the offline root of trust as a program of its own (p6-ops 4.2, 9.1):
//
//	ctrlz-root keygen|init|rotate|sign-manifest ...
//
// It is a file of the release set, beside ctrlz-host and server.sh, built for linux/amd64 and windows/amd64. It is not
// inside panel-<version>.ctrlz: that file is verified against the root this program makes, so a person who has only the
// files of a release must be able to run it before anything else is trusted, on a machine with no network.
//
// It only wraps internal/rootcmd, which is `ctrlz root` of the main binary, so the two cannot differ: the same commands,
// the same files and the same refusal of a machine that has the marks of a panel server. It links no server, database or
// network client code; main_test.go holds its import graph to that.
package main

import (
	"context"
	"os"

	"github.com/Kup1ng/CtrlZ-Panel/internal/rootcmd"
)

func main() { os.Exit(run(os.Args[1:])) }

func run(args []string) int {
	return rootcmd.Run(context.Background(), args, rootcmd.Env{Prog: "ctrlz-root"})
}
