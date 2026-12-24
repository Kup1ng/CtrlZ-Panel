package store

import "github.com/google/uuid"

// wildcardSuffixOfKey is the literal suffix of a wildcard rule as SQL reads it from the text of r.rule_key.
const wildcardSuffixOfKey = `substring(r.rule_key from '\*[^.]*\.(.*)$')`

// qWildcardSuffixOver groups the switched-on wildcard rules of one profile by the literal suffix the blob indexes them under,
// and answers with a suffix that holds more than $4 of them and at least one of the ids in $3.
//
// The blob takes at most blob.MaxBucket wildcard rules on one suffix, so a profile that passes it cannot be compiled and stays
// frozen on the nodes. The save path asks this after it wrote, so that no ordinary save gets there.
//
// The suffix is the text of rule_key after the label that holds the star, which is what rules.Pattern.LiteralSuffix cuts from the
// wire form (TestWildcardSuffixSQLMatchesLiteralSuffix holds the two). Only a rule the request touched is a reason to refuse: a
// profile that passed the line before this check existed must stay editable, or it could never be mended (switch one off, delete).
const qWildcardSuffixOver = `WITH added AS (SELECT unnest($3::uuid[]) AS id),
wild AS (
  SELECT ` + wildcardSuffixOfKey + ` AS suffix, r.id IN (SELECT a.id FROM added a) AS touched
  FROM ctrlz.rules r
  WHERE r.tenant_id = $1 AND r.profile_id = $2 AND r.enabled AND r.match_kind IN ('subdomains', 'glob')
)
SELECT suffix FROM wild GROUP BY suffix HAVING count(*) > $4::int AND bool_or(touched) LIMIT 1`

// WildcardSuffixOver says whether a literal suffix now holds more than max switched-on wildcard rules of the profile and one of
// those is among ids: the rules the request inserted, gave a new pattern or switched on. It is asked under the guard, after the
// writes and before the mark, so racing writers are ordered by the profile's row lock, and the caller rolls back when it says yes.
func (t Tx) WildcardSuffixOver(w ProfileWrite, ids []uuid.UUID, max int) (bool, error) {
	if err := t.check(w); err != nil {
		return false, err
	}
	if len(ids) == 0 {
		return false, nil
	}
	var suffix *string
	err := t.tx.QueryRow(t.ctx, qWildcardSuffixOver, t.tenant, w.id, ids, int32(max)).Scan(&suffix)
	return notFound(err)
}
