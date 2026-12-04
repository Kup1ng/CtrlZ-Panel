package httpx

import (
	"bytes"
	"context"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/admission"
	"github.com/Kup1ng/CtrlZ-Panel/internal/apispec"
	"github.com/Kup1ng/CtrlZ-Panel/internal/assets"
)

// The weights of the two routes that decode a logo (P4b 13.2): POST /assets, and an import, whose document may carry one. The
// tables of the weight test name the shapes of the other heavy routes; these are pinned here so that a weightOf edited back to
// the default fails, and the worst image a logo may be is held under the weight it was given.

func TestTheLogoRoutesHaveTheWeightOfAnExport(t *testing.T) {
	for _, c := range []struct {
		op   string
		size int64
		want int64
	}{
		{"uploadAsset", 1, admission.WeightExport},
		// C12-r1-7: the Activity Log CSV holds a 15 MiB file and a block of the reader, so it is no 16 MiB operation.
		{"exportAnalyticsLogs", 1, admission.WeightExport},
		{"uploadAsset", assets.MaxLogoBytes * 4 / 3, admission.WeightExport},
		{"importProfile", 1, admission.WeightExport},
		{"importProfile", 1 << 20, admission.WeightExport},
		{"importProfile", 1<<20 + 1, admission.WeightLarge},
	} {
		if got := weightOf(apispec.Operation{ID: c.op}, c.size); got != c.want {
			t.Errorf("%s with a body of %d bytes weighs %d MiB, want %d", c.op, c.size, got>>20, c.want>>20)
		}
	}
}

// worstLogos are the largest legal images that can be made with the standard library: a canvas of 1,024 by 1,024 that fits in
// 256 KiB, as a PNG written with the slowest compression and as a JPEG. A progressive JPEG and a WebP have no encoder in the
// module, so their decoders are held by the header check (assets.MaxLogoSide) and the scan limit (assets.MaxJPEGScans) alone.
func worstLogos(t *testing.T) map[string][]byte {
	t.Helper()
	img := image.NewNRGBA(image.Rect(0, 0, assets.MaxLogoSide, assets.MaxLogoSide))
	for y := 0; y < assets.MaxLogoSide; y++ {
		for x := 0; x < assets.MaxLogoSide; x++ {
			img.SetNRGBA(x, y, color.NRGBA{R: uint8(x >> 2), G: uint8(y >> 2), B: 128, A: 255})
		}
	}
	var p, j bytes.Buffer
	if err := (&png.Encoder{CompressionLevel: png.BestCompression}).Encode(&p, img); err != nil {
		t.Fatal(err)
	}
	if err := jpeg.Encode(&j, img, &jpeg.Options{Quality: 60}); err != nil {
		t.Fatal(err)
	}
	out := map[string][]byte{"png": p.Bytes(), "jpeg": j.Bytes()}
	for name, raw := range out {
		if len(raw) > assets.MaxLogoBytes {
			t.Fatalf("the %s of the test is %d bytes, above the %d a logo may be: make the picture flatter", name, len(raw), assets.MaxLogoBytes)
		}
	}
	return out
}

func TestTheWorstLogoDecodeStaysUnderItsWeight(t *testing.T) {
	for name, raw := range worstLogos(t) {
		var err error
		base, peakLive := measureHeap(admission.WeightExport, func() { _, err = assets.Normalize(context.Background(), raw) })
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		t.Logf("%s: base %d MiB, live peak %d MiB of %d", name, base>>20, (peakLive-min(peakLive, base))>>20, admission.WeightExport>>20)
		if peakLive > base && peakLive-base > uint64(admission.WeightExport) {
			t.Errorf("%s: a logo decode reached %d MiB live, its weight is %d MiB", name, (peakLive-base)>>20, admission.WeightExport>>20)
		}
	}
}
