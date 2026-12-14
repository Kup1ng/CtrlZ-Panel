package api

import (
	"github.com/Kup1ng/CtrlZ-Panel/internal/authtest/isolation"
)

// The isolation fixture of the data-sources route (docs/specs/p6-catalog.md 15.2, 17.1, rule isolation-success-coverage). The route answers the
// same list to every tenant and reads one global table, so the fixture is a Shows case: B reads it with a session of its own, and the harness
// holds that nothing A owns (its ids, phone, notes and every key it holds in a table the services write) is in the answer.
func (e *isoEnv) catalogDataFixtures() map[string]isolation.Fixture {
	b := func() *tn { return e.n[isolation.B] }
	plain := func(w isolation.Who) {
		n := e.n[w]
		n.sess = e.session(n, false)
	}
	return map[string]isolation.Fixture{
		"listCatalogDataSources": {Effect: isolation.Shows, Status: 200, Arrange: plain,
			Call: func() isolation.Result { return result(b().sess.get("/catalog/data-sources")) }},
	}
}
