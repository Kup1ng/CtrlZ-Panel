# The web placeholder image of the VM lab (p6-ops 9.2 "as built", 11.6): a static busybox page server that stands in for
# the two Next.js dashboards, so the lab can run `ctrlz-host install` and `docker compose up --wait` without the HeroUI
# token and the CDN that deploy/docker/web.Dockerfile needs (rule 9, and D69: the lab builds nothing from the internet).
#
# One build, two names, because both web services run the same page:
#   docker build -f deploy/docker/web-placeholder.Dockerfile -t ctrlz/web-panel:<version> -t ctrlz/web-admin:<version> .
#
# This image is lab-only. It carries the label org.ctrlz.lab=1, which `ctrlz-release build panel` refuses in any release
# whose builder is not a lab build (internal/release labimage.go), and it is in no image list of a release.
#
# Why a `node` here: docker-compose.yml gives web-panel and web-admin the healthcheck `node -e "fetch('http://127.0.0.1:3000/fa/login',
# ...)"`, and release.yml (the file the installer runs the stack with) cannot reset it: it is generated, and it only names an
# image, a pull policy and a reset build. `host-compose.sh up` waits for every service to be healthy, so an image with no
# node would never become healthy and install step 5 would fail. The shim answers the same question with busybox's wget (the page
# answers 200), and it is a shell script, so it needs no node. internal/lint TestWebPlaceholderAnswersTheBaseHealthcheck holds
# the two together: a change of that healthcheck in docker-compose.yml fails there until the shim follows.
#
# The busybox is the one caddy-init runs (same tag, same digest: the lint reads the Compose file and compares), so the lab
# loads one busybox archive and not two.
FROM busybox:1.37@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec
LABEL org.ctrlz.lab=1
# The pages. The home page is the one of CI's static override (deploy/compose/web-placeholder), copied from there so that
# there is one; /fa/login is the page the healthcheck asks for, and its own file because the real login page is not this one.
COPY --chmod=0644 deploy/compose/web-placeholder/index.html /www/index.html
COPY --chmod=0644 deploy/docker/web-placeholder/login.html /www/fa/login
COPY --chmod=0755 deploy/docker/web-placeholder/node /usr/local/bin/node
# Numeric ids: the compose file runs the services as 65532 with a read-only root, and httpd writes nothing.
USER 65532:65532
EXPOSE 3000
CMD ["httpd", "-f", "-p", "3000", "-h", "/www"]
