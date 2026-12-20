# The name of a lab release (p7-admin-ops 10.9, 12(g)): dotted decimal as the host orders releases (internal/release CompareVersions) and
# as the builder and the audit log accept them (release.ValidName: two or three numbers of at most three digits). It is 0.<days since
# 2026-01-01>.<hundreds of seconds of the day>, so a later build has a higher name for about 2.7 years and is always below a real
# release (26.x). Sourced by lab-release.sh; internal/release/labname_test.go runs it, so the two grammars cannot drift apart again.
#
# lab_release_name EPOCH_SECONDS prints the name.
lab_release_name() {
  local t=$1
  echo "0.$(( (t - 1767225600) / 86400 )).$(( (t % 86400) / 100 ))"
}
