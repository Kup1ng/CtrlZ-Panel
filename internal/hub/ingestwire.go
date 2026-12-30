package hub

import (
	"errors"
	"fmt"

	"github.com/Kup1ng/CtrlZ-Shared/spool"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubingest"
	"github.com/Kup1ng/CtrlZ-Panel/internal/secret"
)

// IngestStore is what the ingest pool is asked (P5 5.5): the maps the writer judges by, the state rows and the gaps.
type IngestStore interface {
	hubingest.MapsStore
	hubingest.DB
}

// IngestDeps turns the analytics ingest on (P5 5). Without it the hub answers UploadLogs with Unimplemented and keeps a sealed or lost
// counters batch with FULL, as it did before P5, which is what a hub of a test or of a deployment with no ClickHouse does.
type IngestDeps struct {
	// Dir is the hub_spool volume.
	Dir string
	// SpoolKeyPEM is the PKCS #8 PEM of spool_key; SpoolKeyPrevPEM is spool_key_prev and is empty when no rotation is going on.
	SpoolKeyPEM, SpoolKeyPrevPEM secret.Bytes
	// Sink is ClickHouse as ctrlz_ingest.
	Sink hubingest.Sink
	// LogsQuota and CountersQuota are the bytes of WAL for each node (CTRLZ_HUB_WAL_LOGS_MAX, CTRLZ_HUB_WAL_COUNTERS_MAX); zero takes 12 GiB and 512 MiB.
	LogsQuota, CountersQuota int64
}

// spoolKeys parses the two keys and says the public half of the current one, which every NodeConfig carries.
func (d *IngestDeps) spoolKeys() (cur, prev secret.Bytes, pub []byte, err error) {
	var none secret.Bytes
	curRaw, err := hubingest.ParseSpoolKey(d.SpoolKeyPEM.Reveal())
	if err != nil || curRaw == nil {
		return none, none, nil, errors.New("hub: the spool key is not an X25519 key in PEM")
	}
	cur = secret.TakeBytes(curRaw)
	prevRaw, err := hubingest.ParseSpoolKey(d.SpoolKeyPrevPEM.Reveal())
	if err != nil {
		return none, none, nil, errors.New("hub: the previous spool key is not an X25519 key in PEM")
	}
	prev = secret.TakeBytes(prevRaw)
	if pub, err = spool.PublicKey(cur.Reveal()); err != nil {
		return none, none, nil, fmt.Errorf("hub: spool key: %w", err)
	}
	return cur, prev, pub, nil
}

// viewReady says the log view holds a membership. Before that, on a hub that waits for the log of a restore (p4-nodes 5.5), the pair
// rule refuses every node, so what nodes send is kept unjudged or left with them.
func (h *Hub) viewReady() bool {
	_, _, found := h.view.Membership()
	return found
}

// buildIngest makes the analytics ingest from the deps, on the ingest pool, with the log view as the pair rule and the levels.
func (h *Hub) buildIngest(d Deps, cur, prev secret.Bytes) (*hubingest.Ingest, error) {
	if h.view == nil {
		return nil, errors.New("hub: the analytics ingest needs the log view")
	}
	return hubingest.New(hubingest.Config{
		Dir: d.Ingest.Dir, SpoolKey: cur, SpoolKeyPrev: prev, Sink: d.Ingest.Sink, DB: d.Stores.Ingest,
		Maps: hubingest.NewHolder(hubingest.StoreSource(d.Stores.Ingest, d.Now), d.Now), View: h.view, Ready: h.viewReady, Now: d.Now, Log: d.Log,
		Raise: h.raise, Resolve: h.resolve, LogsQuota: d.Ingest.LogsQuota, CountersQuota: d.Ingest.CountersQuota,
	})
}
