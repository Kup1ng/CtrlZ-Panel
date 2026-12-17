# .github/ci

Helpers of `.github/workflows/ci.yml` and `.github/workflows/timing.yml`. The long explanation, with what stays local and why,
is `ci/github/README.md` of the owner's workspace; this is the short map.

| file | job | what it is |
|---|---|---|
| `plan.sh`, `plan/main.go` | `plan` | `plan` cuts the tree into test and mutant shards; `prove` recomputes the universe and fails unless every package, every `internal/api` test and every mutant is in exactly one shard and the rest shard names exactly the tests it must run (the mutants left to the local run are named); `local-mutants` prints their ids |
| `shardrun/main.go` | `tests`, `mutants`, `static` | runs one shard (or, with `module <dir>`, a whole Go module) and fails it unless everything it was given has a result of the right kind; repeats a measuring guard that skips as noise; writes skips and timings to the job summary |
| `static.sh` | `static` | the part of `scripts/ci.sh` before the image build |
| `gofiles.sh` | `static`, `tests (lab)` | fails on a `_test.go` file that go leaves out on the runner (a GOOS suffix, a build tag) in `shared/`, which the planner does not prove, and on any `go.mod` other than the root's and `shared/`'s; the same file as in the Node overlay (run as `gofiles.sh <module> <repository root>`) |
| `lab.sh` | `tests (lab)` | `shared/` with the build tag `ctrlz_lab` (gofiles, build, vet, the whole module judged by `shardrun module shared`), the root module built and vetted under the tag, and the root packages whose Go files differ under it tested (shard `lab-root`; the first lab-tagged test files, accepted by name in the planner with check 0c, came with lane LABCAT); with none, it says so |
| `compose.sh` | `compose smoke` | the Compose smoke with an IPv6 client address added to the runner, run under `CTRLZ_CI=1` and `CTRLZ_SMOKE_IPV6` so the smoke itself fails instead of skipping its IPv6 check |
| `build-image.sh` | `tests` (the shard that needs the image), `compose smoke` | builds `ctrlz/panel:dev` with the build output kept and its end printed on a failure; a failure of the `go mod download` step alone (the build's one fetch, from the module proxy) is tried again twice, since go.sum pins every module; any other failure fails at once |
| `install-tools.sh` | `static`, `scan` | `go install` of buf, the two protobuf generators (versions read from `scripts/ci.sh`), gitleaks and govulncheck at exact versions; each `go install` is tried up to three times, because a network error reading sum.golang.org reddened `static` once |
| `images.sh` | `tests`, `mutants`, `compose smoke`, `timing` | `before` lists the images of the runner, `after` fails for any image that appeared since whose digest is not pinned by the Compose file, a Dockerfile or a digest constant of the non-test Go files under `deploy/` (the reaper image `deploy.PinReaper` pulls), or that is not another name for such an image (the Panel's own build and build layers excepted); the reaper of testcontainers is switched off on the runner and this proves nothing took its place |
| `timing.sh` | `timing` (`timing.yml`) | every nightly timing test the tag adds (`-tags timing`, derived from the tree; one with no rule fails the job), each run again once before a failure is reported, and never green for a run that skipped or took fewer samples than the test's default (500, 100) |
| `xray-corpus.sh` | `xray corpus` | fetches the pinned Xray release (the pin of the Node overlay's `xray-check.sh`), checks its SHA-256 and `.dgst`, proves `xray run -test` refuses a bad config, and runs `TestAcceptedCorpusPassesXrayRunTest` of `internal/xraycorpus` with `CTRLZ_XRAY_BIN` set; a skip there fails, while the test shards accept that skip by its reason |
| `web.sh` | `plan`, `web` | the web job (D94): `plan` says whether this run carries it (main, `ci/full-*`, a run by hand, and a lane that changes a path the job reads; `web-inputs` is that rule), `lock` is the last use of root and makes the user `ctrlzweb` that runs all of the tree's code (the runner's own user keeps the token in its worker's memory), `toolchain` fetches Node and pnpm against pinned hashes, `deps` installs as `ctrlzweb` with every script off (`npmrc-check` refuses a registry or credential line by number, never printing it), `heroui` is the one step with the HeroUI install token and runs the HeroUI postinstall alone, from a closure of registry tarballs that `web.sh` pins by sha512 and installs itself in `/opt/ctrlz-web/heroui` (under root-owned folders, never the web user's home), `run` writes stand-ins for the Dana font and the Glass rules the snapshot does not hold and runs steps 1 to 9 of `scripts/ci-web.sh`; the job summary says what the stand-ins leave unproved |
| `summary.sh` | `summary` | table of job durations, and a failure if any job failed (a skipped mutants or web job only when the plan said so) |
| `weights.json` | `plan` | estimated seconds per package and per mutant (`mutant_seconds`: the mutants whose gap before their `killed` line was 10 s or more in a run, 87 now; a guess at the order of the shards, see the comment in the file), to balance the shards; refresh it from the "Slowest packages" tables and the `killed` lines of a run |

The directory starts with a dot, so `./...` never matches it: `go list ./...`, `go vet ./...`
and the test partition do not see these programs. Run them by path, for example
`go run ./.github/ci/plan prove -in plan.json`.

`static.sh` is a copy of part of `scripts/ci.sh`. A change to the static part of `ci.sh`
must be made there as well.
