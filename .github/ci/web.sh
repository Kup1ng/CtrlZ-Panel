#!/bin/sh
# The web jobs of the Panel (Plan.md D94): steps 1 to 9 of scripts/ci-web.sh on GitHub runners. One script with one phase per
# step of a job, so that ci/github/check-tree.mjs can pin each step of those jobs by its exact run line. For a tree whose
# ci-web.sh takes a part, the job web runs steps 1 to 8 and each cell of the job web-tests runs one part of the browser tests
# of step 9 (see "parts" below); for one that does not, the job web runs steps 1 to 9. The two webstack jobs (T-401) run
# step 10, on a rootless Docker daemon of the web user. The jobs of steps 1 to 9 have the same steps:
#
#   plan        (plan job, called by plan.sh) web=1 or 0 and web_tests=1 or 0 on $GITHUB_OUTPUT: which web jobs this run carries
#   web-inputs  reads changed paths on stdin and prints those the web job reads (the rule of plan, testable on its own)
#   parts       exit 0 when the tree's ci-web.sh takes a part (summary.sh asks in its own checkout)
#   part-line   reads on stdin the line a part wrote and prints it only when it has the shape of that part's line
#   npmrc-check refuses an .npmrc that names a registry or a credential, printing line numbers only (the rule of deps)
#   lock        the last step with root: a second user for the tree's code, then no sudo, no Docker, no ptrace, no core dump
#   lock-stack  lock, after what root must set up for a rootless daemon (webstack jobs only)
#   toolchain   Node 26.13.1 and pnpm 12.18.0 from pinned archives checked against pinned hashes, into /opt/ctrlz-web/tool
#   deps        as the web user: pnpm install --frozen-lockfile with every lifecycle script and every pnpmfile off
#   heroui      the ONE step that holds the HeroUI install token: the HeroUI postinstall from the closure pinned below, alone
#   run         as the web user: stand-ins for the two files the snapshot lacks, then scripts/ci-web.sh, whole or the one part
#   stack-flows, stack-functional
#               as the web user: the same stand-ins, a rootless daemon, the Panel image, then step 10 of scripts/ci-web.sh
#   lab-images  the job web-images of vmlab.yml: the same stand-ins and daemon, then the two dashboard images of the VM lab, saved
#               where labweb.sh seal takes them to encrypt them for the lab's job
#
# Two users. The runner's worker process keeps the token in its memory for the whole job, to mask it in the log, and runs
# as the user `runner`; a process of that same user can raise the worker's core limit and kill it into a core dump, or
# replace an assembly the worker has not loaded yet. So no code of the tree runs as `runner`: lock makes the user ctrlzweb,
# copies the checkout into its home, and leaves one sudo rule, runner to ctrlzweb for the as-web phases of a root-owned
# copy of this script. ctrlzweb cannot signal, trace or read a process of `runner`, cannot write the runner's files, and
# has no sudo. The runner's own steps run only this script.
#
# Who gets the token. Not the tree's lockfile: a tree can change what its install loads (overrides, patchedDependencies,
# packageExtensions, a link: or npm: alias, a hoisting setting) without touching the overlay. The heroui phase therefore
# builds the package and its whole closure itself, from the registry tarballs named in heroui_closure below with their
# sha512, in pnpm's own layout in a folder of its own, runs the postinstall there with an environment emptied of all but
# PATH, a throwaway HOME and the token, and then copies the downloaded package over the tree's stub. The token is never an
# argument, never in a file (the step searches every file of the web user for it), and no process of the web user outlives
# the step that had it.
#
# Nothing here prints the token. Its length is the one property of it that is printed. The output of the postinstall is
# printed only through a filter that replaces the token, so a message that quotes it (a URL, a request body) shows ***.
set -eu
here=$(cd "$(dirname "$0")/../.." && pwd)
work="${RUNNER_TEMP:-${TMPDIR:-/tmp}}/ctrlz-web"
web_user=ctrlzweb
web_home=/home/ctrlzweb
opt=/opt/ctrlz-web
tree="$web_home/tree"

fail() { printf 'web: %s\n' "$*" >&2; exit 1; }

# ---- parts -----------------------------------------------------------------------------------------------------------
# Step 9 runs in parts so that no part takes much over 40 minutes (the whole of it took 2 h 20 min), and so that steps 2 to 8
# have their verdict in a job of their own. Nothing built passes between these jobs: the build holds HeroUI Pro code, which must
# never be in an artifact or a cache entry of a public repository in a form others can read, so every part installs and builds for
# itself and is one more HeroUI download. (The one hand-over between jobs is vmlab.yml's: two images sealed to a key that the
# receiving job makes for one run and destroys, labweb.sh.) web_parts is the number of cells of web-tests; ci.yml's matrix,
# check-tree.mjs and summary.sh say the same number, and web.test.mjs compares them.
web_parts=4
# Does the tree's ci-web.sh take a part? The one rule, asked by plan, by run and by the summary job, each in its own checkout.
# A tree that does not (one cut before the switch) runs steps 1 to 9 as one, in the job web, as before.
parts_known() { grep -q 'CTRLZ_WEB_GITHUB_PART' "$here/scripts/ci-web.sh" 2>/dev/null; }
# stdin is what the tree wrote for part $1 (scripts/ci-web-parts.mjs): printed back only when it is one line of that part and of
# that shape, counts and hashes and nothing else, so that nothing else of the web user's file reaches an output of the job.
part_line() {
  line=$(head -c 513)
  app='[0-9]{1,6}:[0-9]{1,6}:[0-9]{1,6}:[0-9a-f]{64}'
  [ "$(printf '%s\n' "$line" | wc -l)" -eq 1 ] || return 1
  printf '%s\n' "$line" | grep -Eqx "part=$1 panel=$app admin=$app reruns=[0-9]" || return 1
  printf '%s\n' "$line"
}

# ---- the pins -------------------------------------------------------------------------------------------------------
# Node: https://nodejs.org/dist/v26.13.1/SHASUMS256.txt (read 2026-12-04); the run also reads that file and requires the
# same line, as xray-corpus.sh does with the release's .dgst. A bump changes the version and the hash together, and the
# engines range of package.json.
node_version=v26.13.1
node_archive=node-$node_version-linux-x64.tar.xz
node_sha256=5c063e46bab0fbc1c17cc445d7ff129cbdcd0471be6ed83b6ab864f8143bc864
# pnpm 12 is a native binary, published as @pnpm/exe.<platform>. The integrity is the npm registry's, and the same string
# stands in the tree's pnpm-lock.yaml (packageManagerDependencies); a lockfile that pins another one is refused, so the
# packageManager field and the binary cannot disagree.
pnpm_version=12.18.0
pnpm_integrity='sha512-OJ+X2wcraldCwj75pCIerWARQSRpdfj0eBTs/2ODyhfeW46ylOnjTIE/GKra6Mn6E72/gBmXS8igrUioa+F9fQ=='
# The code that gets the token: the stub @heroui-pro/react and everything it loads, one package per line as
# "name version integrity dependency@version...", a leading ? marking an optional one. It is the closure of the stub in the
# Panel's pnpm-lock.yaml, and ci/github/web.test.mjs fails when the two differ; heroui refuses a tree whose lockfile pins
# another stub. A bump of @heroui-pro/react or heroui-pro changes this list in the same commit as the lockfile.
heroui_stub='@heroui-pro/react 1.0.0-beta.11'
heroui_closure='
@heroui-pro/react 1.0.0-beta.11 sha512-nD2pRPr+GAw5TtNCxoXjq24APmgVHjqPbY81TQlRpz6nKNBGJpj+eF8K7QevTQYmZa2So3iIA3LbmJsf8Q85vg== chalk@5.6.2 heroui-pro@1.0.0-beta.14
chalk 5.6.2 sha512-7NzBL0rN6fMUW+f7A6Io4h40qQlG+xGmtMxfbnH/K7TAtt8JQWVQK+6g0UXKMeVJoyV5EkkNsErQ8pVD3bLHbA==
heroui-pro 1.0.0-beta.14 sha512-Q56lE9bVb92HTsqZRUVTaCF6NRMaC4l/BdR7dZp/t3B0vhNYtAKxNinKn5P+g8/vt5YZagjKriU05c+PCmWcGQ== @clack/prompts@1.1.0 chalk@5.6.2 commander@14.0.3 eventsource@4.1.0 figlet@1.11.0 find-up@7.0.0 jwt-decode@4.0.0 open@11.0.0 semver@7.7.2 tar@7.5.21 yaml@2.9.0 ?@zowe/secrets-for-zowe-sdk@8.29.4
@clack/prompts 1.1.0 sha512-pkqbPGtohJAvm4Dphs2M8xE29ggupihHdy1x84HNojZuMtFsHiUlRvqD24tM2+XmI+61LlfNceM3Wr7U5QES5g== @clack/core@1.1.0 sisteransi@1.0.5
commander 14.0.3 sha512-H+y0Jo/T1RZ9qPP4Eh1pkcQcLRglraJaSLoyOtHxu6AapkjWVCy2Sit1QQ4x3Dng8qDlSsZEet7g5Pq06MvTgw==
eventsource 4.1.0 sha512-2GuF51iuHX6A9xdTccMTsNb7VO0lHZihApxhvQzJB5A03DvHDd2FQepodbMaztPBmBcE/ox7o2gqaxGhYB9LhQ== eventsource-parser@3.1.1
figlet 1.11.0 sha512-EEx3OS/l2bFqcUNN2NM9FPJp8vAMrgbCxsbl2hbcJNNxOEwVe3mEzrhan7TbJQViZa8mMqhihlbCaqD+LyYKTQ== commander@14.0.3
find-up 7.0.0 sha512-YyZM99iHrqLKjmt4LJDj58KI+fYyufRLBSYcqycxf//KpBk9FoewoGX0450m9nB44qrZnovzC2oeP5hUibxc/g== locate-path@7.2.0 path-exists@5.0.0 unicorn-magic@0.1.0
jwt-decode 4.0.0 sha512-+KJGIyHgkGuIq3IEBNftfhW/LfWhXUIY6OmyVWjliu5KH1y0fw7VQ8YndE2O4qZdMSd9SqbnC8GOcZEy0Om7sA==
open 11.0.0 sha512-smsWv2LzFjP03xmvFoJ331ss6h+jixfA4UUV/Bsiyuu4YJPfN+FIQGOIiv4w9/+MoHkfkJ22UIaQWRVFRfH6Vw== default-browser@5.5.1 define-lazy-prop@3.0.0 is-in-ssh@1.0.0 is-inside-container@1.0.0 powershell-utils@0.1.0 wsl-utils@0.3.1
semver 7.7.2 sha512-RF0Fw+rO5AMf9MAyaRXI4AV0Ulj5lMHqVxxdSgiVbixSCXoEmmX/jk0CuJw4+3SqroYO9VoUh+HcuJivvtJemA==
tar 7.5.21 sha512-XdhtCvlMywwxpCW8YEq3lOXBJpUPTR2OHHcwLPO3HwsJqOHa2Ok/oJ7ruGzp+JrKoRPVCzJwAdEjqLW/vNRPHA== @isaacs/fs-minipass@4.0.1 chownr@3.0.0 minipass@7.1.3 minizlib@3.1.0 yallist@5.0.0
yaml 2.9.0 sha512-2AvhNX3mb8zd6Zy7INTtSpl1F15HW6Wnqj0srWlkKLcpYl/gMIMJiyuGq2KeI2YFxUPjdlB+3Lc10seMLtL4cA==
@zowe/secrets-for-zowe-sdk 8.29.4 sha512-fiRfuEuFNapwhVbN3LJIA2ZgVajNB+QNFN7O7ES/fIYGM612PKcXuvbZUJSlU69IZ8eUF8SP+9OnveK4s+GLgw==
@clack/core 1.1.0 sha512-SVcm4Dqm2ukn64/8Gub2wnlA5nS2iWJyCkdNHcvNHPIeBTGojpdJ+9cZKwLfmqy7irD4N5qLteSilJlE0WLAtA== sisteransi@1.0.5
sisteransi 1.0.5 sha512-bLGGlR1QxBcynn2d5YmDX4MGjlZvy2MRBDRNHLJ8VI6l6+9FUiyTFNJ0IveOSP0bcXgVDPRcfGqA0pjaqUpfVg==
eventsource-parser 3.1.1 sha512-EKN1vKAMcZ8MlYMpaNuxN6R9yakzH6uajHcHVTqWJzvu5pWw9DyhbP35HH8MVBQ+dZjAfDxk+A8NiR9KWaXiyQ==
locate-path 7.2.0 sha512-gvVijfZvn7R+2qyPX8mAuKcFGDf6Nc61GdvGafQsHL0sBIxfKzA+usWn4GFC/bk+QdwPUD4kWFJLhElipq+0VA== p-locate@6.0.0
path-exists 5.0.0 sha512-RjhtfwJOxzcFmNOi6ltcbcu4Iu+FL3zEj83dk4kAS+fVpTxXLO1b38RvJgT/0QwvV/L3aY9TAnyv0EOqW4GoMQ==
unicorn-magic 0.1.0 sha512-lRfVq8fE8gz6QMBuDM6a+LO3IAzTi05H6gCVaUpir2E1Rwpo4ZUog45KpNXKC/Mn3Yb9UDuHumeFTo9iV/D9FQ==
default-browser 5.5.1 sha512-m1pAzaJgZ/gssEqlOhJkPJp8Xly7QyW6xcrkUa2KKcDeDSEMP7X8xipU3snUcfisTQx0w1AGae+9UtJSfVnXGw== bundle-name@4.1.1 default-browser-id@5.0.1
define-lazy-prop 3.0.0 sha512-N+MeXYoqr3pOgn8xfyRPREN7gHakLYjhsHhWGT3fWAiL4IkAt0iDw14QiiEm2bE30c5XX5q0FtAA3CK5f9/BUg==
is-in-ssh 1.0.0 sha512-jYa6Q9rH90kR1vKB6NM7qqd1mge3Fx4Dhw5TVlK1MUBqhEOuCagrEHMevNuCcbECmXZ0ThXkRm+Ymr51HwEPAw==
is-inside-container 1.0.0 sha512-KIYLCCJghfHZxqjYBE7rEy0OBuTd5xCHS7tHVgvCLkx7StIoaxwNW3hCALgEUjFfeRk+MG/Qxmp/vtETEF3tRA== is-docker@3.0.0
powershell-utils 0.1.0 sha512-dM0jVuXJPsDN6DvRpea484tCUaMiXWjuCn++HGTqUWzGDjv5tZkEZldAJ/UMlqRYGFrD/etByo4/xOuC/snX2A==
wsl-utils 0.3.1 sha512-g/eziiSUNBSsdDJtCLB8bdYEUMj4jR7AGeUo96p/3dTafgjHhpF4RiCFPiRILwjQoDXx5MqkBr4fwWtR3Ky4Wg== is-wsl@3.1.1 powershell-utils@0.1.0
@isaacs/fs-minipass 4.0.1 sha512-wgm9Ehl2jpeqP3zw/7mo3kRHFp5MEDhqAdwy1fTGkHAwnkGOVsgpvQhL8B5n1qlb01jV3n/bI0ZfZp5lWA1k4w== minipass@7.1.3
chownr 3.0.0 sha512-+IxzY9BZOQd/XuYPRmrvEVjF/nqj5kgT4kEq7VofrDoM1MxoRjEWkrCC3EtLi59TVawxTAn+orJwFQcrqEN1+g==
minipass 7.1.3 sha512-tEBHqDnIoM/1rXME1zgka9g6Q2lcoCkxHLuc7ODJ5BxbP5d4c2Z5cGgtXAku59200Cx7diuHTOYfSBD8n6mm8A==
minizlib 3.1.0 sha512-KZxYo1BUkWD2TVFLr0MQoM8vUUigWD3LlD83a/75BqC+4qE0Hb1Vo5v1FgcfaNXvfXzr+5EhQ6ing/CaBijTlw== minipass@7.1.3
yallist 5.0.0 sha512-YgvUTfwqyc7UXVMrB+SImsVYSmTS8X/tSrtdNZMImM+n7+QTriRXyXim0mBrTXNeqzVF0KWGgHPeiyViFFrNDw==
p-locate 6.0.0 sha512-wPrq66Llhl7/4AGC6I+cqxT07LhXvWL08LNXz1fENOw0Ap4sRZZ/gZpTTJ5jpurzzzfS2W/Ge9BY3LgLjCShcw== p-limit@4.0.0
bundle-name 4.1.1 sha512-DdH81/zPLVS11EUgWq3tEu/xn+EzljlMYooDNdzWEnFha3R3NBMpMV1UqYIpjYHV/SgpFKMIX1Oh7o06SjM/oA== run-applescript@7.1.0
default-browser-id 5.0.1 sha512-x1VCxdX4t+8wVfd1so/9w+vQ4vx7lKd2Qp5tDRutErwmR85OgmfX7RlLRMWafRMY7hbEiXIbudNrjOAPa/hL8Q==
is-docker 3.0.0 sha512-eljcgEDlEns/7AXFosB5K/2nCM4P7FQPkGc/DWLy5rmFEWvZayGrik1d9/QIY5nJ4f9YsVvBkA6kJpHn9rISdQ==
is-wsl 3.1.1 sha512-e6rvdUCiQCAuumZslxRJWR/Doq4VpPR82kqclvcS0efgt430SlGIk05vdCN58+VrzgtIcfNODjozVielycD4Sw== is-inside-container@1.0.0
p-limit 4.0.0 sha512-5b0R4txpzjPWVw/cXXUResoD4hb6U/x9BH08L7nw+GN1sezDzPdxeRvpc9c433fZhBan/wusjbCsqwqm4EIBIQ== yocto-queue@1.2.2
run-applescript 7.1.0 sha512-DPe5pVFaAsinSaV6QjQ6gdiedWDcRCbUuiQfQa2wmWV7+xC9bGulGI8+TdRmoFkAPaBXk8CrAbnlY2ISniJ47Q==
yocto-queue 1.2.2 sha512-4LCcse/U2MHZ63HAJVE+v71o7yOdIe4cZ70Wpf8D/IyjDKYQLV5GD46B+hSTjJsvV5PztjvHoU580EftxjDZFQ==
'
fetch() { curl -fsSL --proto '=https' --tlsv1.2 --retry 3 --retry-all-errors -o "$1" "$2"; }
integrity() { printf 'sha512-%s' "$(openssl dgst -sha512 -binary "$1" | base64 -w0)"; }
# The three phases that run as the web user, each through the one sudo rule that lock leaves.
# sudo starts from an empty environment (env -i): the first run (47433825448) showed that what sudo passes on is not what the
# design assumed, and a value sudo hands over stays readable in /proc/<pid>/environ of the as-web shell even after
# as_web_env unsets it. The token of the heroui phase goes on stdin, which env -i leaves alone.
as_web() { env -i /usr/bin/sudo -n -u "$web_user" /bin/sh "$opt/web.sh" as-web "$1"; }
# A phase of the web user prints into the step's own log, where the runner also reads workflow commands: a line such as
# "::set-output name=part_2::<any text>" from a spec, or from a dependency that runs in the build, would become an output of
# the step, and the job web-tests hands those on to the job that holds the run's token. So commands are stopped around every
# phase. The line that starts them again names 16 random bytes made here, which the tree cannot know in time (echo and
# printf are builtins, so they are in no argument list). stderr goes the same way: the runner reads the two streams apart,
# and a line of the tree on stderr could be read after the line that starts commands again. A process that the tree leaves
# running could still print after it; summary.sh therefore prints no text of a part's line.
as_web_muted() {
  mute=$(od -An -N 16 -tx1 /dev/urandom | tr -d ' \n')
  [ "${#mute}" = 32 ] || fail "$1: no random word to stop the workflow commands with"
  echo "::stop-commands::$mute"
  rc=0
  as_web "$1" 2>&1 || rc=$?
  # On a line of its own even when the tree's last one did not end, or commands would stay stopped.
  printf '\n::%s::\n' "$mute"
  return "$rc"
}
locked() { [ -f "$opt/web.sh" ] && id -u "$web_user" >/dev/null 2>&1 || fail "$1: the lock step did not run (no $opt/web.sh or no user $web_user)"; }

# ---- plan ------------------------------------------------------------------------------------------------------------
# Which runs carry the web job. HeroUI counts one download for each install of @heroui-pro/react that reuses nothing, per
# token and per UTC day, and a runner always starts empty (no cache action is allowed here, D62). So every web job is one
# download, and on a lane branch it is also two to three hours of runner time ahead of the verdict. The rule:
#   - main, ci/full-<label> and a run started by hand: always (a branch is about to land, or someone asked);
#   - a lane branch ci/<label>: only when a path the web job reads differs from the snapshot of main on GitHub. A lane that
#     touches only the Go side gets web=0 and the summary says that main's run carries the web verdict for that web tree.
#   - anything this cannot decide (main cannot be fetched, no repository name) runs the job: a download is cheaper than a
#     gap in the verdict.
# The list of web paths is a guess about readers, so it can miss one (a new web test that reads a Go file). web.test.mjs
# reads the Panel's web sources for Go-side paths and fails when this rule drops one, and main and ci/full-* never skip:
# a miss on a lane is caught there before the branch lands.
web_inputs() {
  awk '
    $0 == "" { next }
    # Go-side files that web tests read as contracts: fieldCodes.test.ts (adminapi, pwstrength), errors.test.ts (httpx),
    # auditView.test.ts (the audit registry) and kindPresets.test.ts (the preset seed, which tsc also compiles). fieldCodes.test.ts
    # reads the installer in nodeadmin as well, and adminAlertText.test.ts the alert kinds of every Postgres migration, of the
    # store and of the writers that say what happened in a reason (the compiler and the periodic jobs).
    /^internal\/(adminapi|auth\/pwstrength|auth\/audit|httpx|nodeadmin|store|compiler|worker\/periodic)\// { print; next }
    /^migrations\/(seed|postgres)\// { print; next }
    # e2e-seed.test.ts (tools/web-lint) holds the SMS template keys of scripts/e2e-seed.mjs against this one file.
    /^internal\/sms\/templates\.go$/ { print; next }
    /^(cmd|internal|shared|migrations)\// { next }
    /^(go\.mod|go\.sum|mutants\.yaml|codegraph\.json)$/ { next }
    # docs/runbooks and docs/licences are read by unit tests; the rest of docs/ is not.
    /^docs\/(runbooks|licences)\// { print; next }
    /^docs\// { next }
    /^\.githooks\// { next }
    # The overlay: this script and the workflow are web inputs; the Go helpers and the manifest the publisher writes are not.
    /^\.github\/ci\/web\.sh$/ { print; next }
    /^\.github\/workflows\/ci\.yml$/ { print; next }
    /^\.github\// { next }
    # Everything else, including a path nobody listed, is read by the web job until shown otherwise.
    { print }'
}

web_plan() {
  out="${GITHUB_OUTPUT:-/dev/null}"
  decide() { echo "web=$1" >>"$out"; echo "web plan: web=$1: $2"; browser_plan "$1"; }
  # The webstack jobs (step 10, T-401) take hours and two downloads. While summary.sh names a row in webstack_open they gate
  # nothing, and a landing must not wait for them: they run on ci/webstack-<label> and by hand alone. The commit that
  # empties that line makes them gate, and run on main and on ci/full-* as well. A tree whose summary.sh does not have the
  # line runs them there: running rather than guessing.
  stack=0
  stack_row=$(sed -n 's/^webstack_open="\([^"]*\)"$/\1/p' "$(dirname "$0")/summary.sh" 2>/dev/null || true)
  case "${GITHUB_EVENT_NAME:-}" in workflow_dispatch) stack=1 ;; esac
  case "${GITHUB_REF_NAME:-}" in
    ci/webstack-*) stack=1 ;;
    main|ci/full-*) [ -n "$stack_row" ] || stack=1 ;;
  esac
  echo "webstack=$stack" >>"$out"
  echo "web plan: webstack=$stack"
  case "${GITHUB_EVENT_NAME:-}" in
    workflow_dispatch) decide 1 "a run started by hand"; return 0 ;;
  esac
  case "${GITHUB_REF_NAME:-}" in
    main) decide 1 "main"; return 0 ;;
    ci/full-*) decide 1 "$GITHUB_REF_NAME is the run asked before a branch lands"; return 0 ;;
    ci/*) ;;
    *) decide 1 "not a lane branch (${GITHUB_REF_NAME:-no branch name})"; return 0 ;;
  esac
  if [ -z "${GITHUB_REPOSITORY:-}" ]; then decide 1 "no repository name, so main cannot be read; running rather than guessing"; return 0; fi
  url="${GITHUB_SERVER_URL:-https://github.com}/$GITHUB_REPOSITORY.git"
  # The repository is public and the checkout keeps no credential, so this is an anonymous read of the main snapshot.
  if ! git -C "$here" fetch --quiet --depth=1 --no-tags "$url" refs/heads/main 2>/dev/null; then
    decide 1 "main could not be fetched from $url; running rather than guessing"; return 0
  fi
  base=$(git -C "$here" rev-parse --short FETCH_HEAD)
  # --no-renames: a rename then lists its old path as well (as a deletion), so a web input moved to a Go-side or docs path
  # still counts; with git's default rename detection --name-only prints only the new name.
  if ! changed=$(git -C "$here" diff --no-renames --name-only FETCH_HEAD HEAD); then decide 1 "could not compare with main $base"; return 0; fi
  inputs=$(printf '%s\n' "$changed" | web_inputs)
  total=$(printf '%s\n' "$changed" | grep -c . || true)
  if [ -z "$inputs" ]; then
    decide 0 "$total path(s) differ from main's snapshot $base and none is read by the web job; main's run carries the web verdict for this web tree"
  else
    n=$(printf '%s\n' "$inputs" | grep -c . || true)
    decide 1 "$n of $total path(s) that differ from main's snapshot $base are read by the web job, first: $(printf '%s\n' "$inputs" | head -n 1)"
  fi
}

# web_tests=1 or 0: do the jobs web-tests run? Only beside the job web, only for a tree whose ci-web.sh takes a part, and not on
# ci/webfast-<label>, which asks for steps 1 to 8 alone, so that a type or text mistake costs minutes and no browser test. A
# run started by hand on such a branch runs everything, as for every other word of the plan (CJ2-r3-s-3).
browser_plan() {
  tests=0
  if [ "$1" != 1 ]; then
    why="the job web does not run"
  elif ! parts_known; then
    why="the tree's scripts/ci-web.sh takes no part, so the job web runs steps 1 to 9 as one"
  elif webfast; then
    why="$GITHUB_REF_NAME asks for steps 1 to 8 alone: the browser tests are NOT run"
  else
    tests=1
    why="the job web runs steps 1 to 8 and the $web_parts jobs web-tests run the browser tests"
  fi
  echo "web_tests=$tests" >>"$out"
  echo "web plan: web_tests=$tests: $why"
}
webfast() {
  [ "${GITHUB_EVENT_NAME:-}" != workflow_dispatch ] || return 1
  case "${GITHUB_REF_NAME:-}" in ci/webfast-*) return 0 ;; esac
  return 1
}

# ---- lock ------------------------------------------------------------------------------------------------------------
# The last use of root in the job, before any code of the tree runs and before the token exists. One root shell does it all,
# because its last act removes the runner's own sudo:
#   - ptrace_scope 3 (no attach of one process to another, and it cannot be lowered again until a reboot), no core dumps
#     (core_pattern to /bin/false, suid_dumpable 0), no Docker daemon and no socket;
#   - the user ctrlzweb with no sudo and no extra group, its home 0700 with a copy of the checkout without .git, and the
#     runner's home closed to other users;
#   - a root-owned copy of this script in /opt/ctrlz-web, and /opt/ctrlz-web/tool for the toolchain (owned by runner,
#     readable by all, writable by runner only);
#   - every sudoers.d file that grants without a password removed, and one rule written: runner may run the three as-web
#     phases of that copy as ctrlzweb. Running as the lesser user gives runner nothing it does not have.
# Each property is then proved from outside. `sudo -n -l` lists every rule usable without a password, those of /etc/sudoers
# and of any group included, so a rule limited to some commands (apt-get as root) is found too; any such rule but the one
# above, or a Defaults that drops the password check, fails the job.
web_lock() { # 0 for the web job, 1 for a webstack job (lock-stack)
  stack=$1
  # "Re-run failed jobs" of vmlab.yml would start web-images again beside the first attempt's artifacts: refused here, the job's
  # first step after the checkout, before a HeroUI download is spent (labweb.sh refuses it in the lab's job).
  if [ "${GITHUB_JOB:-}" = web-images ] && [ "${GITHUB_RUN_ATTEMPT:-}" != 1 ]; then
    fail "lock: a re-run cannot hand images over (the artifacts of the first attempt stay); start a new run"
  fi
  [ "$(id -u)" != 0 ] || fail "lock: runs as the runner's user, not as root"
  runner_user=$(id -un)
  runner_home=$(getent passwd "$runner_user" | cut -d: -f6)
  [ -d "$here/.github/ci" ] || fail "lock: no checkout at $here"
  sudo -n env PATH=/usr/sbin:/usr/bin:/sbin:/bin SRC="$here" RUNNER_USER="$runner_user" RUNNER_HOME="$runner_home" OPT="$opt" WEB_USER="$web_user" WEB_HOME="$web_home" STACK="$stack" sh -eu -s <<'ROOT'
sysctl -q -w kernel.yama.ptrace_scope=3
sysctl -q -w 'kernel.core_pattern=|/bin/false'
sysctl -q -w fs.suid_dumpable=0
systemctl stop docker.socket docker.service containerd.service >/dev/null 2>&1 || true
rm -f /var/run/docker.sock /run/docker.sock
useradd --system --create-home --home-dir "$WEB_HOME" --shell /usr/sbin/nologin --user-group "$WEB_USER"
chmod 0700 "$WEB_HOME"
# The runner image leaves a default ACL that names other users on the folder above, and every folder made below it takes it
# over. In the user namespace of a rootless Docker those ids have no meaning, so the daemon could not copy an image's folder
# into a new volume ("failed to set xattr system.posix_acl_default ... invalid argument", run 51674326074). Dropped before
# anything is made in there; the canary container of the stack phase shows that it worked.
setfacl -R -b "$WEB_HOME" 2>/dev/null || true
install -d -o root -g root -m 0755 "$OPT"
# /opt on the runner image is writable by every user (run 47441618605: heroui refused it), so the web user could plant a
# node_modules or package.json there, above the pinned closure, during deps. It goes back to root's alone before any tree
# code runs; nothing of this job creates anything directly in /opt after this.
parent=$(dirname "$OPT")
chown root:root "$parent"
chmod 0755 "$parent"
setfacl -b "$parent" 2>/dev/null || true
install -o root -g root -m 0644 "$SRC/.github/ci/web.sh" "$OPT/web.sh"
install -d -o "$RUNNER_USER" -g "$(id -gn "$RUNNER_USER")" -m 0755 "$OPT/tool"
# Where heroui builds the pinned closure: the web user's own folder, but under root-owned ones (/opt/ctrlz-web, /opt, /),
# so no node_modules or package.json of the tree can stand in a folder that node or a find-up passes through from there.
install -d -o "$WEB_USER" -g "$WEB_USER" -m 0700 "$OPT/heroui"
# Where a browser part leaves its one line for the run step, which reads it as data (part_line).
install -d -o "$WEB_USER" -g "$WEB_USER" -m 0755 "$OPT/report"
mkdir "$WEB_HOME/tree"
tar -C "$SRC" --exclude=./.git -cf - . | tar -C "$WEB_HOME/tree" -xf -
chown -R "$WEB_USER:$WEB_USER" "$WEB_HOME"
chmod 0750 "$RUNNER_HOME"
if [ "$STACK" = 1 ]; then
  # What a rootless Docker daemon of the web user needs, all of it before any code of the tree runs (p1-frontend 16.3): the
  # helpers, a range of subordinate ids, user namespaces that AppArmor does not confine, ports 80 and 443 for a user, the
  # kernel modules that such a daemon cannot load, a runtime directory, and the host folders the compose file mounts.
  # The job's start, from which the stack phase counts its own time bound.
  date +%s >"$OPT/start"
  export DEBIAN_FRONTEND=noninteractive
  # docker-ce-rootless-extras brings dockerd-rootless.sh and the rootlesskit it is made for. The runner image installs docker-ce
  # without its recommended packages and then removes Docker's apt source and key (actions/runner-images, install-docker.sh),
  # so the package has no source there. Docker's repository is put back for this one install, trusted by the one key whose
  # fingerprint is pinned here, and taken away again.
  docker_key=/etc/apt/keyrings/ctrlz-docker.asc
  docker_list=/etc/apt/sources.list.d/ctrlz-docker.list
  install -d -m 0755 /etc/apt/keyrings
  curl -fsSL --proto '=https' --tlsv1.2 --retry 3 --max-time 60 https://download.docker.com/linux/ubuntu/gpg -o "$docker_key"
  chmod 0644 "$docker_key"
  # Every primary key of the file, not the first: apt would trust each key that a keyring holds.
  gpghome=$(mktemp -d)
  got=$(GNUPGHOME="$gpghome" gpg --batch --show-keys --with-colons "$docker_key" | awk -F: '$1 == "pub" { p = 1; next } p && $1 == "fpr" { print $10; p = 0 }')
  rm -rf "$gpghome"
  [ "$got" = 9DC858229FC7DD38854AE2D88D81803C0EBFCD88 ] || { echo "web: lock: the key of Docker's apt repository is not the pinned one" >&2; exit 1; }
  codename=$(. /etc/os-release && echo "$VERSION_CODENAME")
  echo "deb [arch=$(dpkg --print-architecture) signed-by=$docker_key] https://download.docker.com/linux/ubuntu $codename stable" >"$docker_list"
  apt-get update -qq
  apt-get install -y -qq --no-install-recommends uidmap slirp4netns "docker-ce-rootless-extras=$(dpkg-query -W -f '${Version}' docker-ce)" >/dev/null
  rm -f "$docker_list" "$docker_key"
  command -v dockerd-rootless.sh >/dev/null 2>&1 || { echo "web: lock: no dockerd-rootless.sh on this runner" >&2; exit 1; }
  grep -q "^$WEB_USER:" /etc/subuid || usermod --add-subuids 1000000-1065535 --add-subgids 1000000-1065535 "$WEB_USER"
  sysctl -q -w kernel.apparmor_restrict_unprivileged_userns=0
  sysctl -q -w net.ipv4.ip_unprivileged_port_start=80
  modprobe -a ip_tables ip6_tables iptable_nat ip6table_nat br_netfilter nf_tables
  install -d -o "$WEB_USER" -g "$WEB_USER" -m 0700 "/run/user/$(id -u "$WEB_USER")"
  install -d -o "$WEB_USER" -g "$WEB_USER" -m 0755 /srv/ctrlz /etc/ctrlz /etc/ctrlz/trust /var/lib/ctrlz-host /etc/chrony/ctrlz-nts
  # The judge of the images, kept where the tree's code cannot rewrite it before it runs.
  install -o root -g root -m 0644 "$SRC/.github/ci/images.sh" "$OPT/images.sh"
  : >"$OPT/stack"
fi
for f in /etc/sudoers.d/*; do
  if [ -f "$f" ] && grep -q NOPASSWD "$f"; then rm -f "$f"; fi
done
# A name with a dot is skipped by sudo, so the rule is checked under one and then moved into place.
c="/bin/sh $OPT/web.sh as-web"
printf '%s ALL=(%s) NOPASSWD: %s deps, %s heroui, %s run, %s stack-flows, %s stack-functional, %s lab-images\n' "$RUNNER_USER" "$WEB_USER" "$c" "$c" "$c" "$c" "$c" "$c" >/etc/sudoers.d/ctrlz.web
chmod 0440 /etc/sudoers.d/ctrlz.web
visudo -cqf /etc/sudoers.d/ctrlz.web
mv /etc/sudoers.d/ctrlz.web /etc/sudoers.d/ctrlzweb
ROOT
  [ "$(cat /proc/sys/kernel/yama/ptrace_scope)" = 3 ] || fail "lock: ptrace_scope is not 3"
  [ "$(stat -c '%U:%G %a' "$(dirname "$opt")")" = "root:root 755" ] || fail "lock: $(dirname "$opt") is not root:root 755"
  [ "$(cat /proc/sys/kernel/core_pattern)" = '|/bin/false' ] || fail "lock: core_pattern is not |/bin/false"
  [ "$(cat /proc/sys/fs/suid_dumpable)" = 0 ] || fail "lock: suid_dumpable is not 0"
  if sudo -n true 2>/dev/null; then fail "lock: sudo to root still works without a password"; fi
  rules=$(sudo -n -l 2>/dev/null) || fail "lock: sudo -n -l does not list the one rule of the web user"
  # What sudo does with the environment, for the record (the Defaults of the runner image, no value of its environment):
  # pam_env may still add /etc/environment to a session, which as_web_env drops.
  printf '%s\n' "$rules" | sed -n '/^Matching Defaults entries/,/^$/p' | sed '/^$/d; s/^/web lock: sudo /'
  if printf '%s\n' "$rules" | grep -q '!authenticate'; then fail "lock: a sudo Defaults drops the password check (!authenticate)"; fi
  printf '%s\n' "$rules" | grep -q "^[[:space:]]*($web_user) NOPASSWD: /bin/sh $opt/web.sh as-web deps" || fail "lock: the rule of the web user is not in place"
  other=$(printf '%s\n' "$rules" | grep NOPASSWD | grep -v "^[[:space:]]*($web_user) NOPASSWD: " || true)
  [ -z "$other" ] || fail "lock: another rule still runs without a password: $other"
  if [ -S /var/run/docker.sock ] || [ -S /run/docker.sock ]; then fail "lock: the Docker socket is still there"; fi
  echo "web lock: no root from here on (sudo only to $web_user), no Docker socket, ptrace_scope 3, core dumps off; the tree's code runs as $web_user in $tree"
}

# ---- toolchain -------------------------------------------------------------------------------------------------------
web_toolchain() {
  locked toolchain
  rm -rf "$work"
  mkdir -p "$work/dl" "$work/pnpm"
  cd "$here"
  fetch "$work/dl/$node_archive" "https://nodejs.org/dist/$node_version/$node_archive"
  fetch "$work/dl/SHASUMS256.txt" "https://nodejs.org/dist/$node_version/SHASUMS256.txt"
  echo "$node_sha256  $work/dl/$node_archive" | sha256sum -c -
  grep -qx "$node_sha256  $node_archive" "$work/dl/SHASUMS256.txt" || fail "toolchain: nodejs.org's SHASUMS256.txt does not carry the pinned hash of $node_archive"
  tar -xJf "$work/dl/$node_archive" -C "$opt/tool"
  mkdir -p "$opt/tool/bin"
  ln -s "$opt/tool/node-$node_version-linux-x64/bin/node" "$opt/tool/bin/node"

  grep -qF "resolution: {integrity: $pnpm_integrity}" pnpm-lock.yaml || fail "toolchain: pnpm-lock.yaml does not pin @pnpm/exe.linux-x64 $pnpm_version with the integrity of this script; bump both together"
  grep -q "^  \"packageManager\": \"pnpm@$pnpm_version\",\$" package.json || fail "toolchain: package.json does not ask for pnpm@$pnpm_version"
  tgz="$work/dl/exe.linux-x64-$pnpm_version.tgz"
  fetch "$tgz" "https://registry.npmjs.org/@pnpm/exe.linux-x64/-/exe.linux-x64-$pnpm_version.tgz"
  [ "$(integrity "$tgz")" = "$pnpm_integrity" ] || fail "toolchain: the pnpm archive does not have the pinned integrity"
  tar -xzf "$tgz" -C "$work/pnpm"
  [ -f "$work/pnpm/package/pnpm" ] || fail "toolchain: the pnpm archive has no package/pnpm"
  install -m 0755 "$work/pnpm/package/pnpm" "$opt/tool/bin/pnpm"
  rm -rf "$work/dl" "$work/pnpm"

  [ "$("$opt/tool/bin/node" -v)" = "$node_version" ] || fail "toolchain: node -v is not $node_version"
  [ "$("$opt/tool/bin/pnpm" -v)" = "$pnpm_version" ] || fail "toolchain: pnpm -v is not $pnpm_version"
  # Playwright drives the runner's own Google Chrome (channel chrome, packages/ui/src/testing/config.ts); nothing downloads a
  # browser. Its version is printed so a failure after an image update can be read against it.
  echo "web toolchain: node $node_version, pnpm $pnpm_version in $opt/tool/bin, $(google-chrome --version 2>/dev/null || echo 'NO google-chrome on the path')"
}

# ---- deps ------------------------------------------------------------------------------------------------------------
web_deps() {
  [ -z "${HEROUI_AUTH_TOKEN:-}" ] || fail "deps: the install token reached a step that runs pnpm"
  locked deps
  # The web job needs the Panel's ci-web.sh that knows the switch of this job (Panel commit "CTRLZ_WEB_GITHUB=1 for the
  # GitHub web job"); an older one would run its own install in step 1. Refused here, before the day's download is spent.
  grep -q 'CTRLZ_WEB_GITHUB' "$here/scripts/ci-web.sh" || fail "deps: the tree's scripts/ci-web.sh does not know CTRLZ_WEB_GITHUB; the Panel commit that adds it must be on this branch"
  # The same for a webstack job (lock-stack left the mark): its switch must be in the tree before a download is spent.
  [ ! -f "$opt/stack" ] || grep -q 'CTRLZ_WEB_STACK_GITHUB' "$here/scripts/ci-web.sh" || fail "deps: the tree's scripts/ci-web.sh does not know CTRLZ_WEB_STACK_GITHUB; the Panel commit that adds it must be on this branch"
  as_web_muted deps
}

# The environment of every as-web phase: as_web starts sudo with env -i, so only what sudo and PAM add is here (pam_env may
# load /etc/environment); every such name is dropped, and each name the tree's scripts read is set here.
as_web_env() {
  [ "$(id -un)" = "$web_user" ] || fail "as-web runs as $web_user only, through the sudo rule of lock"
  if sudo -n true 2>/dev/null; then fail "as-web: $web_user can use sudo"; fi
  # On the first run (47433825448) pnpm read XDG_CONFIG_HOME of the runner's user here. Every exported name is dropped before
  # the few below are set, and a name that survives fails the phase, so nothing that sudo or PAM added (paths, GITHUB_*,
  # ACTIONS_*, RUNNER_*, any credential) reaches the tree's code. The names, never the values, are printed once. sudo starts
  # from env -i, so the shell may have no PATH at all here: the tools of this block are found through a fixed one, set again
  # (not exported) after the loop has dropped every exported name.
  PATH=/usr/bin:/bin
  dropped=$(env | sed -n 's/^\([A-Za-z_][A-Za-z0-9_]*\)=.*/\1/p' | grep -v -x -E 'PWD|OLDPWD|SHLVL' | tr '\n' ' ') || true
  echo "web as-web: dropping the names $dropped"
  for v in $(env | sed -n 's/^\([A-Za-z_][A-Za-z0-9_]*\)=.*/\1/p'); do
    case "$v" in PWD|OLDPWD|SHLVL) ;; *) unset "$v" 2>/dev/null || true ;; esac
  done
  PATH=/usr/bin:/bin
  [ -n "$dropped" ] || fail "as-web: no exported name was listed, so the drop could not have run (sudo with env -i still adds its own)"
  # dash keeps PATH exported through unset (run 47451457434 listed it after the loop): its value is the fixed one set just
  # above, not the runner's, and that is what is required of it.
  [ "$PATH" = /usr/bin:/bin ] || fail "as-web: PATH is not the fixed one after the drop"
  left=$(/usr/bin/env | sed -n 's/^\([A-Za-z_][A-Za-z0-9_]*\)=.*/\1/p' | grep -v -x -E 'PWD|OLDPWD|SHLVL|PATH' | tr '\n' ' ') || true
  [ -z "$left" ] || fail "as-web: names survived the drop: $left"
  PATH="$opt/tool/bin:/usr/local/bin:/usr/bin:/bin"
  HOME="$web_home"
  XDG_CONFIG_HOME="$web_home/.config"
  XDG_CACHE_HOME="$web_home/.cache"
  XDG_DATA_HOME="$web_home/.local/share"
  XDG_STATE_HOME="$web_home/.local/state"
  export XDG_CONFIG_HOME XDG_CACHE_HOME XDG_DATA_HOME XDG_STATE_HOME
  RUNNER_TEMP="$web_home/tmp"
  GITHUB_ACTIONS=true
  CI=true
  LANG=C.UTF-8
  export PATH HOME RUNNER_TEMP GITHUB_ACTIONS CI LANG
  work="$RUNNER_TEMP/ctrlz-web"
  mkdir -p "$work"
  cd "$tree"
}

# Refuses an .npmrc that names a registry or a credential. Only the line numbers are printed, never a line: the lines this
# looks for are the ones that hold a credential (_authToken, _auth, _password), and the job log is public.
npmrc_check() {
  [ -f "$1" ] || return 0
  # Comments and blank lines out first, then the words: a line that starts with _auth= or _password= is caught too.
  n=$(grep -n -v -E '^[[:space:]]*([#;]|$)' "$1" 2>/dev/null | grep -E -i '(registry|_auth|_password|//)' | cut -d: -f1 | tr '\n' ' ' | sed 's/ $//') || true
  [ -z "$n" ] || fail "deps: .npmrc names a registry or a credential on line(s) $n (the lines are not printed)"
}

as_web_deps() {
  # A pnpmfile is code that pnpm runs during an install even with --ignore-scripts, and a config dependency brings one.
  for f in .pnpmfile.cjs .pnpmfile.mjs .pnpmfile.js; do [ ! -e "$f" ] || fail "deps: the tree has $f, code that pnpm would run here"; done
  if grep -q '^configDependencies:' pnpm-workspace.yaml; then fail "deps: pnpm-workspace.yaml has configDependencies, which pnpm installs and runs"; fi
  npmrc_check .npmrc
  # --frozen-lockfile is step 1 of ci-web.sh; scripts are off so no lifecycle script of the tree or of a dependency runs
  # (allowBuilds lets only @heroui-pro/react build, and the heroui step runs its postinstall from its own pinned copy).
  pnpm install --frozen-lockfile --ignore-scripts --ignore-pnpmfile
  pro=$(pro_dir)
  echo "web deps: installed as $(id -un) with scripts off; the HeroUI Pro package is the stub at ${pro#"$tree"/}"
}

# The one installed copy of @heroui-pro/react in the tree.
pro_dir() {
  set -- "$tree"/node_modules/.pnpm/@heroui-pro+react@*/node_modules/@heroui-pro/react
  [ "$#" = 1 ] && [ -d "$1" ] || fail "expected exactly one installed @heroui-pro/react, found: $*"
  printf '%s\n' "$1"
}

# ---- heroui ----------------------------------------------------------------------------------------------------------
web_heroui() {
  # The value may end in a newline or a CR (a secret set from a PowerShell pipe); a UUID holds neither, so both are dropped.
  t=$(printf '%s' "${HEROUI_AUTH_TOKEN:-}" | tr -d '\r\n')
  unset HEROUI_AUTH_TOKEN
  [ -n "$t" ] || fail "heroui: the repository secret HEROUI_AUTH_TOKEN is not set or is empty. The owner sets it once (ci/github/README.md, 'The HeroUI token'); nothing else can"
  # The CDN answers 400 'Invalid request body' to a token one character too long, and the postinstall then prints
  # '[object Object]' (ci-web.sh, step 10a), so the length is checked first. Only the length is printed.
  [ "${#t}" = 36 ] || fail "heroui: the token is ${#t} characters, not the 36 of a CI/CD token (a UUID); the personal token is not the one"
  printf '%s' "$t" | grep -Eqx '[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}' || fail "heroui: the token is 36 characters but not a UUID"
  locked heroui
  # To the web user on its standard input: printf is a builtin, so the value is in no argument list.
  status=0
  printf '%s' "$t" | as_web_muted heroui || status=$?
  t=""
  [ "$status" = 0 ] || exit "$status"
  printf 'frozen lockfile with scripts off (pnpm %s, node %s), then the HeroUI Pro download alone from the pinned closure of %s, one of the day'"'"'s downloads of the token\n' "$pnpm_version" "$node_version" "$heroui_stub" >"$work/installed"
}

# Builds the pinned closure in pnpm's layout under $1: each package at node_modules/.pnpm/<name>@<version>/node_modules/<name>
# with its dependencies linked beside it, so node resolves every import of the HeroUI code to a pinned file and to nothing
# of the tree ($1 is under $opt/heroui, whose parents as_web_heroui proves hold no node_modules, and NODE_PATH is unset).
heroui_install() {
  store="$1/node_modules/.pnpm"
  mkdir -p "$store" "$1/dl"
  printf '%s\n' "$heroui_closure" | while read -r name version want deps; do
    [ -n "$name" ] || continue
    key="$(printf '%s' "$name" | tr / +)@$version"
    tgz="$1/dl/$key.tgz"
    fetch "$tgz" "https://registry.npmjs.org/$name/-/${name##*/}-$version.tgz"
    [ "$(integrity "$tgz")" = "$want" ] || fail "heroui: $name@$version from the registry does not have the pinned integrity"
    mkdir -p "$store/$key/node_modules/$name"
    tar -xzf "$tgz" -C "$store/$key/node_modules/$name" --strip-components=1 --no-same-owner
    for d in $deps; do
      d=${d#\?}
      dname=${d%@*}
      dkey="$(printf '%s' "$dname" | tr / +)@${d##*@}"
      mkdir -p "$(dirname "$store/$key/node_modules/$dname")"
      ln -s "$store/$dkey/node_modules/$dname" "$store/$key/node_modules/$dname"
    done
  done
  rm -rf "$1/dl"
}

as_web_heroui() {
  # No other process of this user lives on into the step that has the token (kill -1 reaches only this user's processes,
  # and not the shell that sends it).
  kill -9 -1 2>/dev/null || true
  t=$(tr -d '\r\n')
  [ "${#t}" = 36 ] || fail "heroui: the token did not reach the web user whole"
  pro=$(pro_dir)
  set -- $heroui_stub
  stub_name=$1 stub_version=$2
  want=$(printf '%s\n' "$heroui_closure" | awk -v n="$stub_name" -v v="$stub_version" '$1 == n && $2 == v { print $3 }')
  # The tree must install the same stub as the pinned closure, or the download would land over another package.
  grep -A1 -xF "  '$stub_name@$stub_version':" pnpm-lock.yaml | grep -qF "resolution: {integrity: $want}" || fail "heroui: pnpm-lock.yaml does not pin $stub_name $stub_version with the integrity of web.sh; bump heroui_closure with the lockfile"
  # The closure and the throwaway HOME live in $opt/heroui, never in the web user's home: node resolves a name it does not
  # find beside the importing package in every parent node_modules, and a find-up for a config file walks the same parents,
  # and the earlier deps phase ran a pnpm install whose settings (modulesDir, a link: dependency) the tree chooses, as this
  # user, so it could have left a node_modules of tree code in /home/ctrlzweb. $opt/heroui is emptied first (every process
  # of this user is gone, so nothing refills it), and each folder above it must be one this user cannot write that holds
  # no node_modules and no package.json.
  hroot="$opt/heroui"
  [ -d "$hroot" ] && [ "$(stat -c %U "$hroot")" = "$web_user" ] || fail "heroui: $hroot is not the web user's folder that lock made"
  find "$hroot" -mindepth 1 -maxdepth 1 -exec rm -rf {} +
  d=$hroot
  while [ "$d" != / ]; do
    d=$(dirname "$d")
    [ ! -w "$d" ] || fail "heroui: $d, above the pinned closure, is writable by $web_user"
    for f in node_modules package.json; do [ ! -e "$d/$f" ] || fail "heroui: $d/$f stands above the pinned closure, where node or a find-up would read it"; done
  done
  iso="$hroot/closure"
  heroui_install "$iso"
  ipro="$iso/node_modules/.pnpm/$(printf '%s' "$stub_name" | tr / +)@$stub_version/node_modules/$stub_name"
  cmp -s "$ipro/package.json" "$pro/package.json" || fail "heroui: the tree's installed $stub_name is not the stub of the pinned closure"
  [ -f "$ipro/dist/postinstall/index.js" ] || fail "heroui: $stub_name has no dist/postinstall/index.js; the HeroUI package changed its install"
  home="$hroot/home"
  log="$work/heroui.log"
  rm -rf "$home"
  mkdir -m 700 "$home"
  status=0
  # The child gets PATH, a throwaway HOME (the HeroUI cache and any credential file land there and are deleted below), CI
  # and the token, and nothing else. The token is handed over as a variable, never as an argument.
  (
    for v in $(env | sed -n 's/^\([A-Za-z_][A-Za-z0-9_]*\)=.*/\1/p'); do
      case "$v" in PATH) ;; *) unset "$v" 2>/dev/null || true ;; esac
    done
    HOME="$home" XDG_CONFIG_HOME="$home/config" XDG_CACHE_HOME="$home/cache" CI=1 NO_COLOR=1 HEROUI_AUTH_TOKEN="$t"
    export HOME XDG_CONFIG_HOME XDG_CACHE_HOME CI NO_COLOR HEROUI_AUTH_TOKEN
    cd "$ipro" && exec node dist/postinstall/index.js
  ) >"$log" 2>&1 || status=$?
  kill -9 -1 2>/dev/null || true
  # The output is judged only in its redacted form, the one that is printed: a hex digit run of the token cannot then read
  # as an HTTP status.
  shown=$(redacted "$t" <"$log")
  rm -f "$log"
  printf '%s\n' "$shown"
  if [ "$status" -ne 0 ]; then
    rm -rf "$home" "$iso"
    if printf '%s\n' "$shown" | grep -Eqi '429|rate.?limit|too many|daily|quota|exceeded'; then
      now=$(date -u +%s)
      left=$(( 86400 - now % 86400 ))
      fail "heroui: HeroUI refused the download for its daily limit on this token, which resets at 00:00 UTC (in $((left / 3600)) h $((left % 3600 / 60)) min). Nothing in the tree is wrong: ask the run again after the reset (publish.mjs ci)"
    fi
    if printf '%s\n' "$shown" | grep -Eqi '401|403|unauthori|forbidden|denied|invalid'; then
      fail "heroui: HeroUI refused the token (the lines above). The owner checks the CI/CD token in the HeroUI dashboard and sets the secret again"
    fi
    fail "heroui: the HeroUI postinstall failed (exit $status, its output above)"
  fi
  stub='"(pre|post)?install": *"'
  if grep -Eq "$stub" "$ipro/package.json"; then rm -rf "$home" "$iso"; fail "heroui: the postinstall exited 0 and the package is still the stub; it printed the lines above"; fi
  # The package holds dist/index.js and one folder per component under dist/components (68 in 1.0.0-beta.11; dist itself
  # has only components, css, libs, postinstall and utils, which run 47446676591 counted as 5 and refused).
  [ -f "$ipro/dist/index.js" ] && [ -d "$ipro/dist/components" ] || fail "heroui: the downloaded package has no dist/index.js or no dist/components"
  n=$(find "$ipro/dist/components" -mindepth 1 -maxdepth 1 -type d | wc -l)
  [ "$n" -ge 20 ] || fail "heroui: the downloaded package has $n folders under dist/components, not the components of HeroUI Pro"
  # Over the tree's stub. The tree's files are hard links into the pnpm store, so each is removed before the copy, which
  # leaves the store's stub as it was.
  for e in $(ls -A "$ipro"); do
    [ "$e" = node_modules ] && continue
    rm -rf "${pro:?}/$e"
    cp -R "$ipro/$e" "$pro/$e"
  done
  version=$(sed -n 's/^  "version": "\(.*\)",$/\1/p' "$pro/package.json" | head -n 1)
  rm -rf "$home" "$iso"
  # The token must be in no file that the tree's code can read afterwards: every file the web user owns, wherever it is
  # (its home with the tree, node_modules and the pnpm store, /tmp, /var/tmp, /dev/shm). Only file names are printed.
  find / /tmp /var/tmp /dev/shm /run -xdev \( -path /proc -o -path /sys \) -prune -o -type f -user "$web_user" -print0 2>/dev/null |
    token_files "$t"
  t=""
  echo "web heroui: HeroUI Pro ${version:-?} from the pinned closure is in place ($n component folders under dist/components); the token is in no file of $web_user, and no process of $web_user outlived the download"
}

# Reads NUL-separated file names on stdin and fails, naming at most 20, when one holds the token in a form a message could
# quote (as is, any case, without its dashes). The token comes in through the environment of node, not its arguments.
token_files() {
  CTRLZ_T="$1" node -e '
    const fs = require("fs");
    const t = process.env.CTRLZ_T; delete process.env.CTRLZ_T;
    const forms = [...new Set([t, t.replace(/-/g, "")].flatMap((s) => [s, s.toLowerCase(), s.toUpperCase()]))].map((s) => Buffer.from(s));
    const names = [...new Set(fs.readFileSync(0).toString("utf8").split("\0").filter(Boolean))];
    const hits = [];
    for (const f of names) {
      let b;
      try { b = fs.readFileSync(f); } catch { continue; }
      if (forms.some((p) => b.includes(p))) hits.push(f);
    }
    if (hits.length) {
      process.stderr.write("web: heroui: these files hold the install token:\n" + hits.slice(0, 20).join("\n") + "\n");
      process.exit(1);
    }
    console.log("web heroui: searched " + names.length + " files of the web user for the token: none holds it");'
}

# Prints stdin with the token replaced, in the forms a message could quote it (as is, any case, without its dashes), at most
# 200 lines. The token comes in through the environment of node, not its arguments.
redacted() {
  CTRLZ_T="$1" node -e '
    const t = process.env.CTRLZ_T; delete process.env.CTRLZ_T;
    const esc = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    const re = new RegExp([t, t.replace(/-/g, "")].map(esc).join("|"), "gi");
    const lines = require("fs").readFileSync(0, "utf8").replace(re, "***").split("\n");
    process.stdout.write(lines.slice(0, 200).join("\n") + (lines.length > 200 ? "\n... (" + (lines.length - 200) + " more lines)" : ""));'
}

# ---- run -------------------------------------------------------------------------------------------------------------
web_run() {
  [ -f "$work/installed" ] || fail "run: the install steps did not finish"
  locked run
  # Which steps of ci-web.sh this job runs. A tree whose ci-web.sh takes no part: steps 1 to 9. Else what CTRLZ_WEB_PART says,
  # which the matrix of web-tests sets (I/N), or `static` in the job web, which sets none.
  part="${CTRLZ_WEB_PART:-}"
  if parts_known; then
    part="${part:-static}"
    case "$part" in
      static) ;;
      [1-9]/"$web_parts") [ "${part%/*}" -le "$web_parts" ] || fail "run: there is no part ${part%/*} of $web_parts" ;;
      *) fail "run: CTRLZ_WEB_PART is static or I/$web_parts" ;;
    esac
  else
    [ -z "$part" ] || fail "run: a part was asked of a tree whose scripts/ci-web.sh takes none"
  fi
  case "$part" in
    '') did="steps 1 to 9"; title="Web (scripts/ci-web.sh steps 1 to 9)" ;;
    static) did="steps 1 to 8"; title="Web (scripts/ci-web.sh steps 1 to 8)" ;;
    *) did="steps 1, 6 and 9 of part $part"; title="Web tests, part ${part%/*} of $web_parts (scripts/ci-web.sh steps 1, 6 and 9)" ;;
  esac
  # The snapshot leaves out two files of the web build for their licences (ci/publish.json): the Dana font and the rules
  # carried over from the HeroUI Pro Glass theme. as-web run gives each a stand-in in the web user's copy, never in a tree
  # that is published; what those two files decide is therefore not proved here, and the job summary says so.
  standins=""
  [ -f "$here/packages/ui/fonts/DanaVF.woff2" ] || standins="$standins dana"
  [ -f "$here/packages/ui/styles/glass-carryover.css" ] || standins="$standins glass"
  status=0
  printf '%s\n' "$part" | as_web_muted run || status=$?
  # The line of a browser part, for the summary job, which judges the parts together: read only when it is a regular file
  # that the web user made (a link could name a file of the runner), short, and of the shape of part_line.
  line=""
  case "$part" in
    */*)
      f="$opt/report/line"
      if [ -f "$f" ] && [ ! -L "$f" ] && [ "$(stat -c %U "$f")" = "$web_user" ] && [ "$(wc -c <"$f")" -le 512 ]; then
        line=$(part_line "$part" <"$f") || line=""
      fi
      [ -z "$line" ] || printf 'part_%s=%s\n' "${part%/*}" "$line" >>"${GITHUB_OUTPUT:-/dev/null}" ;;
  esac
  {
    echo "### $title"
    echo
    echo "Install: $(cat "$work/installed")."
    echo
    echo "The tree's code ran as the user $web_user, which cannot reach the runner's processes or root."
    echo
    if [ "$status" = 0 ]; then echo "Result: $did passed."; else echo "Result: **failed** (exit $status); the failed steps are named at the end of the log, under 'ci-web: FAILED' (lines 'ci-web:   step N:'); a tree whose ci-web.sh has no such summary stopped at the last '== ci-web: step' line."; fi
    case "$part" in */*) echo; if [ -n "$line" ]; then echo "Cases (listed:shard:ran:hash of the list): \`$line\`."; else echo "**No line of its cases**: the part did not get far enough to say what it ran."; fi ;; esac
    echo
    echo "Not proved by this job:"
    echo
    case "$part" in
      static) echo "- **the browser tests** (step 9): the jobs web tests run them, when the run has them; the summary job says whether they ran;" ;;
      */*) echo "- steps 2 to 5, 7 and 8, which the job web runs, and the other parts of step 9;" ;;
    esac
    case "$standins" in *dana*) echo "- **the Dana font**: the build used Geist under Dana's file name (the snapshot has no DanaVF.woff2, a commercial font). The file, its loading and every measure that depends on its metrics are proved only by the local run;" ;; esac
    case "$standins" in *glass*) echo "- **the rules carried over from the Glass theme**: glass-carryover.css was an empty stand-in (HeroUI Pro licence). Their effect (toggle button, badge, table header, chart tooltip, widget shadow) is in no stylesheet that was built or tested here; their own unit test and the lab cases that measure them are local;" ;; esac
    echo "- step 10 of ci-web.sh (images, the Caddy stack, the offline run): the webstack jobs run it, when the run has them; the summary job says whether it has."
  } >>"${GITHUB_STEP_SUMMARY:-/dev/stdout}"
  [ "$status" = 0 ] || fail "run: scripts/ci-web.sh failed (exit $status)"
  case "$part" in */*) [ -n "$line" ] || fail "run: part $part ended and left no line of its cases, so nothing says what it ran" ;; esac
  echo "web run: $did passed; stand-ins:${standins:- none}"
}

# The marker that ci-web.sh step 1 reads in place of its own install (heroui proved what it says), and stand-ins for the two
# files the snapshot lacks. Sets $standins.
web_tree_ready() {
  printf 'done by the web job steps deps and heroui\n' >"$work/installed"
  standins=""
  if [ ! -f packages/ui/fonts/DanaVF.woff2 ]; then
    set -- node_modules/.pnpm/next@*/node_modules/next/dist/next-devtools/server/font/geist-latin.woff2
    [ -f "$1" ] || fail "run: no Geist woff2 in the installed next to stand in for the Dana font"
    [ "$(head -c 4 "$1")" = wOF2 ] || fail "run: $1 is not a woff2 file"
    mkdir -p packages/ui/fonts
    cp "$1" packages/ui/fonts/DanaVF.woff2
    standins="$standins dana"
  fi
  if [ ! -f packages/ui/styles/glass-carryover.css ]; then
    printf '/* Stand-in written by .github/ci/web.sh on the GitHub runner: the snapshot holds no copy of the HeroUI Pro rules. */\n' >packages/ui/styles/glass-carryover.css
    standins="$standins glass"
  fi
}

as_web_run() {
  # The part, on standard input (env -i drops every name): empty for a tree whose ci-web.sh takes none.
  part=""
  IFS= read -r part || true
  case "$part" in
    ''|static|[1-9]/[1-9]) ;;
    *) fail "as-web run: what came on standard input is not a part" ;;
  esac
  grep -q 'CTRLZ_WEB_GITHUB' scripts/ci-web.sh || fail "run: the tree's scripts/ci-web.sh does not know CTRLZ_WEB_GITHUB"
  web_tree_ready
  echo "web run: as $(id -un) in $tree; part: ${part:-none, steps 1 to 9}; stand-ins:${standins:- none}"
  if [ -z "$part" ]; then
    CTRLZ_WEB_GITHUB=1 sh scripts/ci-web.sh </dev/null
    return
  fi
  rm -f "$opt/report/line"
  status=0
  CTRLZ_WEB_GITHUB=1 CTRLZ_WEB_GITHUB_PART="$part" CTRLZ_WEB_PART_REPORT="$opt/report/line" sh scripts/ci-web.sh </dev/null || status=$?
  [ ! -f "$opt/report/line" ] || chmod 0644 "$opt/report/line"
  return "$status"
}

# ---- stack -----------------------------------------------------------------------------------------------------------
# Step 10 of ci-web.sh (T-401, p1-frontend 16.3). The runner's own Docker daemon is root for whoever reaches its socket, and
# lock removed it; the daemon here is rootless and the web user's, so the tree's code gets no more than it had. No image
# is saved, pushed or uploaded, and the daemon ends with the runner.

# The timeout-minutes of the two jobs in ci.yml (web.test.mjs holds them equal). GitHub ends a job that reaches it as
# "cancelled", which names no sub-step and is red even while these jobs do not gate, so the run is ended here first: `timeout`
# on ci-web.sh, stack_margin seconds short of the job's end, counted from lock-stack, the job's first step after the checkout.
stack_minutes() { case "$1" in flows) echo 120 ;; *) echo 270 ;; esac; }
stack_margin=900

web_stack() { # flows|functional
  [ -f "$work/installed" ] || fail "stack-$1: the install steps did not finish"
  [ -z "${HEROUI_AUTH_TOKEN+set}" ] || fail "stack-$1: the install token reached a step that runs the tree's code"
  locked "stack-$1"
  [ -f "$opt/stack" ] || fail "stack-$1: the job was locked with lock, not lock-stack"
  status=0
  as_web_muted "stack-$1" || status=$?
  {
    echo "### Web stack, the $1 part (scripts/ci-web.sh step 10)"
    echo
    case "$status" in
      0) echo "Result: passed." ;;
      124) echo "Result: **failed**: the run reached its time bound; the log names the sub-step it was in, under 'ci-web: FAILED'." ;;
      *) echo "Result: **failed** (exit $status); the failed and the unrun sub-steps are named at the end of the log, under 'ci-web: FAILED'." ;;
    esac
    echo
    echo "Not run through Caddy here: the viewport, language and theme projects of both apps (the panel's w1280-fa-light runs in the offline run of the flows part); the web job runs them against next start. The memory and process limits of the compose file are not applied by a rootless daemon (the compose job proves them), and the Dana font and the Glass rules are stand-ins, as in the web job."
  } >>"${GITHUB_STEP_SUMMARY:-/dev/stdout}"
  [ "$status" = 0 ] || fail "stack-$1: scripts/ci-web.sh failed (exit $status)"
}

# The web user's rootless daemon, judged and tried before it is used. Sets $daemon (its process) and $log.
stack_daemon() {
  XDG_RUNTIME_DIR="/run/user/$(id -u)"
  [ -d "$XDG_RUNTIME_DIR" ] && [ -w "$XDG_RUNTIME_DIR" ] || fail "stack: no runtime directory $XDG_RUNTIME_DIR (lock-stack makes it)"
  DOCKER_HOST="unix://$XDG_RUNTIME_DIR/docker.sock"
  PATH="$PATH:/usr/sbin:/sbin"
  export XDG_RUNTIME_DIR DOCKER_HOST PATH
  log="$work/dockerd.log"
  # cgroupfs, said: on this runner (cgroup v2 under systemd) dockerd picks the systemd cgroup driver, rootless too, and the web
  # user has no session bus, so no container would start while `docker info` still answered. A rootless daemon that is told
  # cgroupfs uses the driver "none": no bus, and no limits (p1-frontend 16.3).
  dockerd-rootless.sh --exec-opt native.cgroupdriver=cgroupfs </dev/null >"$log" 2>&1 &
  daemon=$!
  n=0
  until docker info >/dev/null 2>&1; do
    n=$((n + 1))
    if [ "$n" -gt 60 ] || ! kill -0 "$daemon" 2>/dev/null; then
      tail -n 40 "$log" >&2
      fail "stack: the rootless daemon did not come up"
    fi
    sleep 1
  done
  docker info --format '{{.SecurityOptions}}' | grep -q 'name=rootless' || fail "stack: the daemon that answers is not rootless"
  driver=$(docker info --format '{{.CgroupDriver}}')
  [ "$driver" = none ] || fail "stack: the daemon's cgroup driver is $driver, not none"
  sh "$opt/images.sh" before
  # One container before hours of work: the daemon can start one, can fill a new volume from a folder of the image, and can give
  # it the open files and the sysctl that the stack asks for (deploy/compose). The image is the Node base that the web images are built from, pinned by digest in the tree.
  base=$(sed -n 's/^FROM \(node:[^ ]*@sha256:[0-9a-f]\{64\}\) AS deps$/\1/p' deploy/docker/web-deps.Dockerfile)
  [ -n "$base" ] || fail "stack: deploy/docker/web-deps.Dockerfile has no pinned base image"
  # No command that starts a container may pull (internal/lint, TestEveryImageIsPinnedByDigest), so the pinned base comes in as
  # a build of that one line, started by its id and taken away again: the judge of the images sees nothing new.
  canary=$(printf 'FROM %s\n' "$base" | docker build -q -) || { tail -n 40 "$log" >&2; fail "stack: the rootless daemon cannot fetch the pinned base image"; }
  docker run --pull never --rm --ulimit nofile=65536:65536 --sysctl net.mptcp.enabled=0 -v /home/node "$canary" true || { tail -n 40 "$log" >&2; fail "stack: the rootless daemon cannot run a container"; }
  docker image rm "$canary" >/dev/null
}

as_web_stack() { # flows|functional
  grep -q 'CTRLZ_WEB_STACK_GITHUB' scripts/ci-web.sh || fail "stack: the tree's scripts/ci-web.sh does not know CTRLZ_WEB_STACK_GITHUB"
  web_tree_ready
  echo "web stack-$1: as $(id -un) in $tree; stand-ins:${standins:- none}"
  stack_daemon
  sh .github/ci/build-image.sh
  left=$(($(stack_minutes "$1") * 60 - stack_margin - ($(date +%s) - $(cat "$opt/start"))))
  [ "$left" -ge 600 ] || fail "stack: $left s are left before the time bound of the job, too few to start step 10"
  status=0
  # At the bound: TERM to the whole process group of ci-web.sh, so that it names its sub-step and takes its stack down, and
  # KILL 300 s later. The daemon is outside that group. No input: a group in the background that read a terminal would stop.
  CTRLZ_WEB_STACK_GITHUB="$1" timeout -k 300 "$left" sh scripts/ci-web.sh </dev/null || status=$?
  sh "$opt/images.sh" after || status=1
  kill "$daemon" 2>/dev/null || true
  return "$status"
}

# ---- the VM lab's images ---------------------------------------------------------------------------------------------
# The two real dashboards for the VM lab (vmlab.yml, job web-images; p6-ops 11.6), built on the rootless daemon from the packages
# the heroui step left in the tree. They are saved for labweb.sh seal, which encrypts them; nothing else takes them out.
#
# The bounds of the hand-over are nested (labweb.sh): the build's is here.
lab_build_seconds=1800

web_lab_images() {
  [ -f "$work/installed" ] || fail "lab-images: the install steps did not finish"
  [ -z "${HEROUI_AUTH_TOKEN+set}" ] || fail "lab-images: the install token reached a step that runs the tree's code"
  locked lab-images
  [ -f "$opt/stack" ] || fail "lab-images: the job was locked with lock, not lock-stack"
  status=0
  as_web_muted lab-images || status=$?
  case "$status" in
    0) ;;
    124) fail "lab-images: the build reached its time bound of $lab_build_seconds s" ;;
    *) fail "lab-images: the two images were not built (exit $status)" ;;
  esac
}

as_web_lab_images() {
  [ -f scripts/vmlab/web-images.sh ] || fail "lab-images: the tree has no scripts/vmlab/web-images.sh"
  web_tree_ready
  echo "web lab-images: as $(id -un) in $tree; stand-ins:${standins:- none}"
  stack_daemon
  rm -f "$opt/report/web.tar"
  status=0
  timeout -k 60 "$lab_build_seconds" sh scripts/vmlab/web-images.sh lab </dev/null || status=$?
  sh "$opt/images.sh" after || status=1
  if [ "$status" = 0 ]; then
    if docker save -o "$opt/report/web.tar" ctrlz/web-panel:lab ctrlz/web-admin:lab; then chmod 0644 "$opt/report/web.tar"; else status=1; fi
  fi
  kill "$daemon" 2>/dev/null || true
  # No process of the tree lives on beside the step that reads web.tar (labweb.sh seal): kill -1 reaches only this user's
  # processes, and not the shell that sends it.
  kill -9 -1 2>/dev/null || true
  return "$status"
}

case "${1:-}" in
  plan) web_plan ;;
  web-inputs) web_inputs ;;
  parts) parts_known ;;
  part-line) part_line "${2:?usage: web.sh part-line I/N}" ;;
  npmrc-check) npmrc_check "${2:?usage: web.sh npmrc-check FILE}"; echo "web: ${2} names no registry and no credential" ;;
  lock) web_lock 0 ;;
  lock-stack) web_lock 1 ;;
  toolchain) web_toolchain ;;
  deps) web_deps ;;
  heroui) web_heroui ;;
  run) web_run ;;
  stack-flows) web_stack flows ;;
  stack-functional) web_stack functional ;;
  lab-images) web_lab_images ;;
  as-web)
    case "${2:-}" in
      deps|heroui|run) as_web_env; "as_web_$2" ;;
      stack-flows) as_web_env; as_web_stack flows ;;
      stack-functional) as_web_env; as_web_stack functional ;;
      lab-images) as_web_env; as_web_lab_images ;;
      *) fail "usage: web.sh as-web deps|heroui|run|stack-flows|stack-functional|lab-images" ;;
    esac ;;
  *) fail "usage: web.sh plan|web-inputs|parts|part-line|npmrc-check|lock|lock-stack|toolchain|deps|heroui|run|stack-flows|stack-functional|lab-images" ;;
esac
