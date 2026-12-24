package hubingest

// The live memory P5 may use in the hub, by part (11.6, D31): what the sizes test adds up. Each number is the measured or computed bound of
// the code it names, so a change to one of them is a change to a line of this table and to MEM_HUB, which the Compose profile test reads.
const (
	// BodiesBytes: the request bodies of the two upload streams that are read and not yet answered, 4 MiB each at most (hubnet), and the
	// decoded batch in hand.
	BodiesBytes = 50 << 20
	// PiecesBytes: the rows of the piece being judged (100,000 rows) and its encoded blocks.
	PiecesBytes = 90 << 20
	// OpenedBytes: one opened batch, its plaintext of at most 4 MiB and one row, under the one opening mutex, with the decoder's own.
	OpenedBytes = 10 << 20
	// DomainBytes: DomainArrays arrays of 128 KiB for each of 4 nodes and 2 days.
	DomainBytes = 25 << 20
	// CeilingBytes: 384 bytes of day slots for each of 20,000 tenants and 4 nodes (30 MiB), MaxEndpointShares and MaxSharedShares keys of
	// the Endpoints' shares of the name charge, and a count of them for each account's (node, day) (together under 6 MiB).
	CeilingBytes = 35 << 20
	// MapsBytes: the Endpoint index, the tenants, the floors and the nodes.
	MapsBytes = 20 << 20
	// CutsBytes: MaxPendingCuts marks of days with refused log rows that wait to be written.
	CutsBytes = 2 << 20
	// HubIngestBytes is the ceiling of the sum.
	HubIngestBytes = 235 << 20

	// The sizes the table is built on, for the test.
	sizingNodes   = 4
	sizingTenants = 20_000
	sizingDays    = 2
)
