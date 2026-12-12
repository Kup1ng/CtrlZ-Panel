package app

import (
	"context"
	"log/slog"

	"github.com/Kup1ng/CtrlZ-Panel/internal/geoip"
	"github.com/Kup1ng/CtrlZ-Panel/internal/safego"
)

// geoUnit names the one background loop of this file, for the log line of a recovered panic (a closed set, rule safego).
type geoUnit string

const unitGeoIP geoUnit = "geoip_follow"

func (u geoUnit) Valid() bool { return u == unitGeoIP }

// newGeoIP opens the GeoIP files of the api (p6-catalog 10.3) and starts the loop that follows them. With no directory it returns nil,
// and the api and the statistics reader answer with no city, ISP or network name. A directory with no files yet is not a failure:
// the worker writes them at its first import, and the loop picks them up within a minute. The returned function stops the loop and
// closes the readers (after their own delay, because a request may be inside one).
func newGeoIP(cfg Config, log *slog.Logger) (*geoip.Service, func()) {
	if cfg.GeoIPDir == "" {
		return nil, func() {}
	}
	svc := geoip.New(geoip.Options{Dir: cfg.GeoIPDir, Log: log})
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	safego.Go(log, unitGeoIP, func() {
		defer close(done)
		svc.Run(ctx)
	})
	return svc, func() { stop(); <-done; svc.Close() }
}
