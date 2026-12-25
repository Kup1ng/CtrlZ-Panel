package restore

import (
	"context"
	"errors"
)

// The images that the rig's containers run. On the host that has a panel they come from Compose, through the verbs `pg-image` of host-backup.sh and `image` of
// host-rehearsal.sh. A machine with no panel has no compose.env and no variables (`docker compose config` needs both), so the rehearsal of a staged release gives the
// host ImageOf, which reads the staged tree's own release.yml (J4-D1, release.ServiceImage). The answer still has to be a plain image name.

// ImageOfFunc answers the image of a service of the staged release ("postgres", "migrate", "worker", "clickhouse").
type ImageOfFunc func(ctx context.Context, service string) (string, error)

// serviceImage is the image of a Compose service: by ImageOf when the host has one, else by the verb of the script that owns it.
func (h *RealHost) serviceImage(ctx context.Context, service string, byVerb func() (string, error)) (string, error) {
	var image string
	var err error
	if h.ImageOf != nil {
		image, err = h.ImageOf(ctx, service)
	} else {
		image, err = byVerb()
	}
	if err != nil {
		return "", err
	}
	if !imageRe.MatchString(image) {
		return "", errors.New("the image name of the " + service + " service is not a plain name")
	}
	return image, nil
}

func (h *RealHost) postgresImage(ctx context.Context) (string, error) {
	return h.serviceImage(ctx, "postgres", func() (string, error) { return h.verb(ctx, "pg-image") })
}

// oneOffImage is the image of the release's migrate or worker service.
func (h *RealHost) oneOffImage(ctx context.Context, kind string) (string, error) {
	return h.serviceImage(ctx, kind, func() (string, error) { return h.rverb(ctx, "image", kind) })
}
