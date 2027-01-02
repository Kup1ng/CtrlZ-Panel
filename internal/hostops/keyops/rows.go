package keyops

import (
	"errors"
	"slices"
	"strconv"
	"strings"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore"
	"github.com/Kup1ng/CtrlZ-Panel/internal/keyring"
)

// Rows is how many stored values name each key number, over the whole installation. It holds counts and names of columns only,
// never an id or a value, so a command may print any of it.
type Rows struct {
	cells map[rowKey]int64
}

type rowKey struct {
	domain string
	n      uint16
	column string
}

// claimColumn is the one stored key number that is a column of its own and not the header of a sealed value (P3 7.5).
const claimColumn = "endpoints.claim_link_key"

// ColumnCount is the values of one column under a key number.
type ColumnCount struct {
	Column string
	N      int64
}

// Add counts n values of a column under a key number of a domain.
func (r *Rows) Add(domain string, number uint16, column string, n int64) {
	if r.cells == nil {
		r.cells = map[rowKey]int64{}
	}
	r.cells[rowKey{domain, number, column}] += n
}

// Under is the number of stored values that name key number of domain.
func (r Rows) Under(domain string, number uint16) int64 {
	var total int64
	for k, n := range r.cells {
		if k.domain == domain && k.n == number {
			total += n
		}
	}
	return total
}

// ClaimLinks is how many claim links name key number of domain. They are tagged under auth_mac only.
func (r Rows) ClaimLinks(domain string, number uint16) int64 {
	return r.cells[rowKey{domain, number, claimColumn}]
}

// Columns is Under by column, in name order.
func (r Rows) Columns(domain string, number uint16) []ColumnCount {
	var out []ColumnCount
	for k, n := range r.cells {
		if k.domain == domain && k.n == number && n > 0 {
			out = append(out, ColumnCount{k.column, n})
		}
	}
	slices.SortFunc(out, func(a, b ColumnCount) int { return strings.Compare(a.Column, b.Column) })
	return out
}

// Numbers is every key number that rows of a domain name, ascending.
func (r Rows) Numbers(domain string) []uint16 {
	var out []uint16
	for k, n := range r.cells {
		if k.domain == domain && n > 0 && !slices.Contains(out, k.n) {
			out = append(out, k.n)
		}
	}
	slices.Sort(out)
	return out
}

// CountSQL is the one script the host asks the database, as the superuser of the postgres container: the key numbers of every
// sealed column (the same query as step 8 of a restore) and of the claim links. It reads counts only. Every name in it comes
// from the code, never from input.
func CountSQL() string {
	return restore.KeyNumbersSQL() +
		"SELECT 'cl|' || claim_link_key || '|' || count(*) FROM ctrlz.endpoints WHERE claim_link_key IS NOT NULL GROUP BY claim_link_key;\n"
}

var errCountLine = errors.New("the key number query answered a line that does not read")

// ParseCounts reads the answer of CountSQL. A line it does not understand is an error: a count that was silently dropped would let a
// key that values still name be removed.
func ParseCounts(out string) (Rows, error) {
	var rows Rows
	for _, ln := range strings.Split(out, "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" {
			continue
		}
		f := strings.Split(ln, "|")
		var domain, column, num, count string
		switch {
		case f[0] == "kn" && len(f) == 5:
			domain, column, num, count = f[1], f[2], f[3], f[4]
		case f[0] == "cl" && len(f) == 3:
			domain, column, num, count = keyring.DomainAuthMAC, claimColumn, f[1], f[2]
		default:
			return Rows{}, errCountLine
		}
		n, err := strconv.ParseUint(num, 10, 16)
		if err != nil || !keyring.ValidDomain(domain) {
			return Rows{}, errCountLine
		}
		c, err := strconv.ParseInt(count, 10, 64)
		if err != nil || c < 0 {
			return Rows{}, errCountLine
		}
		rows.Add(domain, uint16(n), column, c)
	}
	return rows, nil
}

var errOpenedLine = errors.New("the key count of the container answered a line that does not read, or stopped before its end")

// The lines of a container's count, which the admin and the tools container print the same way: `oc|column|number|values|opened`,
// then `oc|end`. Every other line is Compose's or the program's own log and is passed over.
const (
	openedPrefix = "oc|"
	openedEnd    = "oc|end"
)

// ParseOpened reads the count of what a container opened, summed by key number. Without the end line the answer is cut and is
// refused: a count that lost a line would report values as readable that nothing tried.
func ParseOpened(out string) (map[uint16]Opened, error) {
	counts := map[uint16]Opened{}
	ended := false
	for _, ln := range strings.Split(out, "\n") {
		ln = strings.TrimSpace(ln)
		if !strings.HasPrefix(ln, openedPrefix) {
			continue
		}
		if ln == openedEnd {
			ended = true
			continue
		}
		f := strings.Split(ln, "|")
		if len(f) != 5 {
			return nil, errOpenedLine
		}
		n, err := strconv.ParseUint(f[2], 10, 16)
		if err != nil {
			return nil, errOpenedLine
		}
		total, err := strconv.ParseInt(f[3], 10, 64)
		if err != nil || total < 0 {
			return nil, errOpenedLine
		}
		open, err := strconv.ParseInt(f[4], 10, 64)
		if err != nil || open < 0 || open > total {
			return nil, errOpenedLine
		}
		c := counts[uint16(n)]
		counts[uint16(n)] = Opened{c.Total + total, c.Open + open}
	}
	if !ended {
		return nil, errOpenedLine
	}
	return counts, nil
}

// opensColumn says whether a container can prove that the values of a column open. sms_outbox is not readable by the admin role,
// no tool opens what doh_token or otp_delivery seal, and a claim link's line is a tag and no sealed value.
func opensColumn(column string) bool {
	switch column {
	case "users.totp_secret_ct", "admin_users.totp_secret_ct", "sms_gateways.credentials_ct", "sms_gateways.credentials_pending_ct":
		return true
	}
	return false
}
