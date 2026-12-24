# The one image of the Panel's Go roles, as a LAB build: api, admin, worker, hub and migrate,
# plus the ctrlz-admin command line, the key tools and rekey.
# The lab build of the Panel image (p6-ops 9.2 "as built", 11.6): the release Dockerfile with two differences, and no
# others. internal/lint TestLabDockerfileIsTheReleaseOneWithTwoLines holds that, line by line.
#
#   1. `go build -tags ctrlz_lab`. The VM lab runs its machines on private addresses, and shared/netclass refuses a
#      private address of a node pair outside a lab build (AllowPrivatePairAddrs), so the release image could not
#      enrol a lab node. The tag is the only switch: it is compiled in, and no environment variable turns it on.
#   2. `LABEL org.ctrlz.lab=1`. internal/release reads that label out of every image archive of `build panel` and
#      refuses the release when the builder is not itself a lab build (labimage.go), so a lab image cannot be signed
#      into a real release by mistake. The label is in the config of the image, which `docker save` writes.
#
# Build from the repository root (the same context and .dockerignore as the release image):
#   docker build -f deploy/docker/lab.Dockerfile -t ctrlz/panel:<version> .
#
# The remaining comments are the release Dockerfile's, kept so that the two files read the same.
#
# The final stage is empty (scratch) on purpose. The binary is static and
# carries its own time zone data. Nothing in the image can be exec'd into a
# shell, and there is no package manager to download from (rule 9: nothing at
# runtime depends on international internet).
#
# The CA bundle is the one file besides the binary. The worker dials the two
# Iranian SMS gateways over TLS (spec 9.3) and a scratch image has no root
# certificates to verify them with. The bundle comes from the build stage and
# adds no network access of its own: the drivers dial their fixed hosts only,
# and the egress network is the only one with a route out (spec 17.2).

# Tag and digest (round 16, admin-r16-1): the tag says what it is, the digest is what is built.
FROM golang:1.27.5@sha256:136941523eae697a27517a6ecc060bdb3638096779dc6159a0760eb4f784a0cd AS build
WORKDIR /src
# The module proxy is a build argument: from some networks (the owner's, for one) the
# default proxy answers 403 and the image cannot be built. go.sum still pins every
# module, so a mirror cannot change what is built. Default is Go's own.
ARG GOPROXY=https://proxy.golang.org,direct
# The module cache layer: only go.mod, go.sum and the shared module change it.
COPY go.mod go.sum ./
COPY shared/go.mod shared/go.sum shared/
RUN go mod download
COPY . .
# ctrlz-admin is the same binary under a second name (spec 17.1): the binary
# chooses the admin command line from the name it was started under, so
# `docker compose exec admin ctrlz-admin ...` needs no second build. COPY of a
# directory keeps a symbolic link as a link, which the image smoke check
# (scripts/image-smoke.sh) confirms.
# The two switches of the release line are an ENV and a flag here: a `NAME=value command` line is an environment
# assignment that internal/lint TestNoPasswordIsAnEnvironmentOfALongRunningProcess lists file by file, and this file
# has no entry there. GOFLAGS=-trimpath and -trimpath are the same switch.
ENV CGO_ENABLED=0
RUN go build -trimpath -tags ctrlz_lab -ldflags="-s -w" -o /out/ctrlz ./cmd/ctrlz \
 && mkdir -p /out/bin /out/spool \
 && mv /out/ctrlz /out/bin/ctrlz \
 && ln -s ctrlz /out/bin/ctrlz-admin \
 && mkdir -p /out/owned/var/lib/ctrlz/hub_public /out/owned/var/lib/ctrlz/artifacts \
 && chown -R 65532:65532 /out/owned/var

FROM scratch
LABEL org.ctrlz.lab=1
COPY --from=build /out/bin/ /usr/local/bin/
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
# The directory of the hub's public files (hub_tls.spki, P4 3.3) is made here and owned by the user the image
# runs as: a named volume takes the ownership of the image's directory the first time it is filled, and a
# scratch image with no such directory gave root's 0755, so the hub (no capabilities, a read-only root) could
# not write the file the install command of a node reads. The artifact store of the compiler (P4 6.5) is the same case:
# the worker writes blobs and snapshots there and the hub reads them. The tree is copied with the owner of every entry
# set, so the parents carry it too.
COPY --from=build --chown=65532:65532 /out/owned/var/ /var/
# An empty /spool owned by the service user: the api mounts its spool volume there (docker-compose.yml), and a new named volume
# takes the owner of the image's directory, so the api can write to it without root. Only the api uses it.
COPY --from=build --chown=65532:65532 /out/spool /spool
# Numeric ids: scratch has no /etc/passwd.
USER 65532:65532
# The runtime prints the arguments of every frame when the process dies of an unrecovered panic or a
# fatal error, and a value passed by value (the ten bytes of a recovery code, a 16-byte key) is printed
# as its words into the container log (round 17, primitives-r17-9). debug.SetTraceback cannot lower the
# level below the default, so the setting has to be in the environment of the process. The panic or fatal
# message and the exit status are still printed; a recovered panic is logged by logattr.Stack, which has
# no arguments to print. internal/lint TestTheImageSilencesGoCrashTracebacks holds this line and the
# Compose file that must not undo it. The setting is a second wall and not the first: the runtime raises
# the level itself for a THROW (a stack overflow, the Go allocator out of memory, a consistency failure of
# the runtime) and prints every goroutine with its arguments whatever the environment says, so no function
# of the Panel takes an array by value (internal/lint TestNoFunctionTakesAnArrayByValue; the crash test of
# internal/logattr shows both cases, round 18, primitives-r18-9).
ENV GOTRACEBACK=none
# The entrypoint stays ctrlz, so `docker run ... ctrlz-admin` reaches the
# "ctrlz-admin" subcommand of cmd/ctrlz (spec 17.1 step 2).
ENTRYPOINT ["/usr/local/bin/ctrlz"]
