package wal

import (
	"context"
	"errors"
	"fmt"
	"math"
	"path/filepath"
	"testing"

	"pgregory.net/rapid"
)

// TestSegmentAndPoolNameProperty isolates §5.3's filename refusal. A lone
// zero-filled file is legal final-segment residue or an inert pool file;
// neither its bytes nor a second name can cause a corruption refusal.
func TestSegmentAndPoolNameProperty(t *testing.T) {
	const dir = "wal"
	ctx := context.Background()
	zeros := make([]byte, MinSegmentSize)
	rapid.Check(t, func(rt *rapid.T) {
		// Both controls provision a successor. Leave room for it in the
		// 16-digit namespace and in the host's sequence range.
		const maxOrigin = min(uint64(math.MaxInt-2), 9_999_999_999_999_998)
		seq := rapid.Uint64Range(1, maxOrigin).Draw(rt, "seq")
		digits := fmt.Sprintf("%016d", seq)
		pos := rapid.IntRange(0, 15).Draw(rt, "position")
		bad := rapid.SampledFrom([]string{"a", "Z", "_", ".", " "}).Draw(rt, "non-digit")
		trim := rapid.IntRange(2, 15).Draw(rt, "trim")

		check := func(name string, want error) {
			fs := newCrashFS()
			f, err := fs.Create(filepath.Join(dir, name))
			if err != nil {
				rt.Fatal(err)
			}
			_, err = f.WriteAt(zeros, 0)
			if err := errors.Join(err, f.Close()); err != nil {
				rt.Fatal(err)
			}
			opts := Options{FS: fs, SegmentSize: MinSegmentSize}
			// Inspect must see the original name before Open can discard
			// the residue or recycle the pool file.
			_, ierr := Inspect(ctx, dir, opts)
			st, oerr := Open(ctx, dir, opts)
			if st != nil {
				if err := st.Close(); err != nil {
					rt.Fatalf("Close after Open(%q): %v", name, err)
				}
			}
			if !errors.Is(ierr, want) || !errors.Is(oerr, want) || (st != nil) != (want == nil) {
				rt.Fatalf("%q: Inspect err=%v, Open err=%v (store=%t), want %v", name, ierr, oerr, st != nil, want)
			}
		}

		for _, suffix := range []string{".seg", ".pool"} {
			check(digits+suffix, nil)
			// Each edit violates the positive, exactly 16 ASCII digits
			// grammar by construction, retaining the suffix under test.
			for _, stem := range []string{
				"", "0000000000000000", digits[trim:], digits[1:],
				"0" + digits, digits + "0", digits + suffix,
				"+" + digits[1:], "-" + digits[1:],
				digits[:pos] + bad + digits[pos+1:],
				"１" + digits[3:], // 16 bytes, not ASCII
				"１" + digits[1:], // 16 characters, not ASCII
			} {
				check(stem+suffix, ErrCorrupt)
			}
		}
	})
}
