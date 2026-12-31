package api

import (
	"context"
	"sort"
	"strings"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/api/gen"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
	"github.com/Kup1ng/CtrlZ-Panel/internal/httpx"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// The word list of the password check (owner decision D64) is compiled into the binary and never changes at run time, so its row is a constant
// here and not a row of catalog_public_sources. Its notice is the one internal/auth/pwstrength/persian/NOTICE.md asks for, shortened to what a
// page can show; updatedAt is the day the list was compiled in.
const (
	wordListName    = "FrequencyWords, Persian"
	wordListAddress = "github.com/hermitdave/FrequencyWords"
	wordListLicence = "CC-BY-SA-4.0"
	wordListNotice  = "Persian word frequency list of the FrequencyWords project (Hermit Dave), from OpenSubtitles2018, CC BY-SA 4.0, changed: normalised and filtered. Used offline to recognise common words in new passwords."
	wordListVersion = "OpenSubtitles2018"
	wordListDate    = "2026-11-20T00:00:00Z"
)

// addressText is where a source is downloaded from, written as text: no scheme, so that nothing on the page can be a link (15.2).
func addressText(urls []string, version string) string {
	if len(urls) == 0 {
		return ""
	}
	a := urls[0]
	a = strings.TrimPrefix(strings.TrimPrefix(a, "https://"), "http://")
	// A GeoIP file has the month in its address; the version the worker recorded is that month, so the text names the file the data came from.
	a = strings.ReplaceAll(a, "{yyyy-mm}", version)
	return a
}

// ListCatalogDataSources is GET /catalog/data-sources (p6-catalog 15.2, 16.3): the texts come from the registry in the binary, the version and
// the time from catalog_public_sources, and the word list of D64 is added. The answer is the same for every tenant; the read goes through the
// tenant's transaction only because that is the one door to the database the tenant API has, and the table holds no tenant.
func (s *Server) ListCatalogDataSources(ctx context.Context, _ gen.ListCatalogDataSourcesRequestObject) (gen.ListCatalogDataSourcesResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	reg, err := source.Load()
	if err != nil {
		return nil, httpx.Internal()
	}
	var rows []store.CatalogPublicSource
	if err := s.readTenant(ctx, p.TenantID, func(tx store.Tx) (e error) { rows, e = tx.CatalogPublicSources(); return }); err != nil {
		return nil, err
	}
	out := gen.ListCatalogDataSources200JSONResponse{Sources: make([]gen.CatalogDataSource, 0, len(rows)+1)}
	for _, r := range rows {
		src, ok := reg.Get(r.ID)
		if !ok {
			// A row of a source the registry no longer lists is left out: the registry is where the licence and the notice are, and a source with
			// neither cannot be shown under Ctrl Z's name.
			continue
		}
		out.Sources = append(out.Sources, gen.CatalogDataSource{Name: r.ID, AddressText: addressText(src.URLs, r.Version), Licence: src.Licence, Notice: src.Notice, Version: r.Version, UpdatedAt: r.UpdatedAt.UTC()})
	}
	sort.Slice(out.Sources, func(i, j int) bool { return out.Sources[i].Name < out.Sources[j].Name })
	at, _ := time.Parse(time.RFC3339, wordListDate)
	out.Sources = append(out.Sources, gen.CatalogDataSource{Name: wordListName, AddressText: wordListAddress, Licence: wordListLicence, Notice: wordListNotice, Version: wordListVersion, UpdatedAt: at})
	return out, nil
}
