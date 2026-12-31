package batchjobs

import (
	"testing"

	"github.com/riverqueue/river"
)

// TestPreviewsRunOneAtATime: a preview may map every table of the catalogue (preview.MaxCatalogBytes) and hold 32 MiB of names, so
// the preview queue is one worker wide, for every tenant together. Catches: a wider preview queue.
func TestPreviewsRunOneAtATime(t *testing.T) {
	if n := riverConfig(Config{}, river.NewWorkers()).Queues[PreviewQueue].MaxWorkers; n != 1 {
		t.Errorf("the preview queue runs %d jobs at once", n)
	}
}
