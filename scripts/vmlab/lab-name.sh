# The name of a lab release (p7-admin-ops 10.9, 12(g)): dotted decimal as the host orders releases (internal/release CompareVersions) and
# as the builder and the audit log accept them (release.ValidName: two or three numbers of at most three digits). It is 0.<days since
# 2026-01-01>.<hundreds of seconds of the day>, so a later build has a higher name for about 2.7 years and is always below a real
# release (26.x). Sourced by lab-release.sh; TestLabReleaseNameIsAValidReleaseName in internal/vmlab/inputs_test.go runs it, so the two
# grammars cannot drift apart again.
#
# lab_release_name EPOCH_SECONDS prints the name. From day 1000 (2028-09-27) the first number would have four digits and ValidName would
# refuse every lab build, so the function fails there, with a line that says why, and the script that sources it stops (F5 of W22 C3).
lab_release_name() {
  local t=$1
  local day
  day=$(( (t - 1767225600) / 86400 ))
  if [ "$day" -lt 0 ] || [ "$day" -gt 999 ]; then
    echo "lab-name.sh: day $day since 2026-01-01 is outside 0..999, the three digits release.ValidName takes; change the epoch of this file" >&2
    return 1
  fi
  echo "0.$day.$(( (t % 86400) / 100 ))"
}
