# The deps image of the two dashboards, made from the packages already installed on this machine (the GitHub webstack jobs,
# docs/specs/p1-frontend.md 16.3). The HeroUI token was used once, by the job's own step, so this file has no secret mount and
# no build argument, and web-deps.Dockerfile.dockerignore gives it only the workspace manifests, the lockfile and node_modules.
# web.Dockerfile takes the result as DEPS_STAGE in place of its own deps-fresh stage, so the two must agree: the same base,
# the same pnpm, the same /src and the same hash of the lockfile. tools/web-lint holds that.
#
#   docker build -f deploy/docker/web-deps.Dockerfile -t ctrlz/web-deps:ci .
FROM node:26.13.1-slim@sha256:abe7e5a82b61a8ef67b315b85497c9e65173387ccf2f4a029248184b8e020be5 AS deps
ENV NEXT_TELEMETRY_DISABLED=1
# The tree was installed at another path. pnpm's check of the dependencies before a run would then install them again,
# which needs the token, so the build of web.Dockerfile must not do that check.
ENV pnpm_config_verify_deps_before_run=false
RUN npm install -g pnpm@12.18.0 && test "$(pnpm -v)" = "12.18.0"
WORKDIR /src
COPY . .
RUN sha256sum pnpm-lock.yaml > /deps-lock.sha256
