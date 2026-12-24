package analytics

// Category groups of 6.6, over the `traffic_cat` of SC 9.5: 0 Uncategorized, 1 to 20 the native filter categories, 101 to 112
// the service categories. A category is stored at query time and never rewritten, so a group is only a way to read it.

// Group is a group of traffic categories.
type Group string

const (
	GroupSecurity      Group = "security"
	GroupContent       Group = "content"
	GroupServices      Group = "services"
	GroupUncategorized Group = "uncategorized"
)

// The wire ids of the three native categories of the group Security: Malware, Phishing and New Domains. The ids are the
// `wire_id` of the catalog's filters (migrations/seed/catalog_filter.json), and a test holds these three to the seed.
const (
	CatMalware    uint16 = 14
	CatNewDomains uint16 = 15
	CatPhishing   uint16 = 16
)

// CategoryGroup says which group a category is in. An id the catalog does not define is Uncategorized, like the hub's write
// of one (5.4).
func CategoryGroup(cat uint16) Group {
	switch {
	case cat == CatMalware || cat == CatPhishing || cat == CatNewDomains:
		return GroupSecurity
	case cat >= 1 && cat <= 20:
		return GroupContent
	case cat >= 101 && cat <= 112:
		return GroupServices
	}
	return GroupUncategorized
}
