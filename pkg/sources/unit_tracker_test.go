package sources

import (
	"fmt"
	"math/rand/v2"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"

	"github.com/trufflesecurity/trufflehog/v3/pkg/context"
)

func TestUnitTrackerPositionWaitsForEarlierItems(t *testing.T) {
	var p Progress
	tracker := NewUnitTracker(context.Background(), &p, "unit", nil)
	finishA, finishB := tracker.Start("a"), tracker.Start("b")

	finishB()
	assert.Empty(t, p.GetEncodedResumeInfoFor("unit"), "a is still being scanned")
	finishA()
	assert.Equal(t, "b", p.GetEncodedResumeInfoFor("unit"))
}

func TestUnitTrackerEnd(t *testing.T) {
	for name, tt := range map[string]struct {
		cancel, complete bool
		marker, want     string
	}{
		"finished, cleared":     {complete: true, want: ""},
		"finished, marked done": {complete: true, marker: "done", want: "done"},
		"failed listing":        {complete: false, marker: "done", want: "c"},
		"cut off":               {cancel: true, complete: true, marker: "done", want: "b"},
	} {
		t.Run(name, func(t *testing.T) {
			var p Progress
			p.SetEncodedResumeInfoFor("other", "kept")
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			tracker := NewUnitTracker(ctx, &p, "unit", nil)

			tracker.Start("a")()
			tracker.Start("b")() // Too soon after a to be saved at once.
			finishC := tracker.Start("c")
			if tt.cancel {
				cancel()
			}
			finishC()
			tracker.End(tt.complete, tt.marker)

			assert.Equal(t, tt.want, p.GetEncodedResumeInfoFor("unit"))
			assert.Equal(t, "kept", p.GetEncodedResumeInfoFor("other"))
		})
	}
}

func TestUnitTrackerSavesWhileTheNextItemIsSlow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var p Progress
		tracker := NewUnitTracker(context.Background(), &p, "unit", nil)
		finishA, finishB, _ := tracker.Start("a"), tracker.Start("b"), tracker.Start("slow")

		finishA()
		finishB()
		assert.Equal(t, "a", p.GetEncodedResumeInfoFor("unit"), "a second save within the interval")
		time.Sleep(unitTrackerSaveInterval)
		synctest.Wait()
		assert.Equal(t, "b", p.GetEncodedResumeInfoFor("unit"))
	})
}

func TestUnitTrackerDelayedSaveDoesNotUndoEnd(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var p Progress
		tracker := NewUnitTracker(context.Background(), &p, "unit", nil)
		tracker.Start("a")()
		tracker.Start("b")()
		tracker.End(true, "done")
		time.Sleep(2 * unitTrackerSaveInterval)
		synctest.Wait()
		assert.Equal(t, "done", p.GetEncodedResumeInfoFor("unit"))
	})
}

// TestUnitTrackerNeverSkips finishes items from many workers, cancels at a
// random item, and checks every item up to the saved position was finished.
func TestUnitTrackerNeverSkips(t *testing.T) {
	const items = 200
	for range 50 {
		var p Progress
		ctx, cancel := context.WithCancel(context.Background())
		tracker := NewUnitTracker(ctx, &p, "unit", nil)
		cutAt := rand.IntN(items)
		var (
			mu       sync.Mutex
			finished = make(map[string]bool)
			wg       sync.WaitGroup
			workers  = make(chan struct{}, 8)
		)
		for i := range items {
			key := fmt.Sprintf("%03d", i)
			finish := tracker.Start(key)
			workers <- struct{}{}
			wg.Go(func() {
				defer func() { <-workers }()
				if i == cutAt {
					cancel()
				}
				if ctx.Err() == nil {
					mu.Lock()
					finished[key] = true
					mu.Unlock()
				}
				finish()
			})
		}
		wg.Wait()
		tracker.End(true, "done")
		cancel()

		position := p.GetEncodedResumeInfoFor("unit")
		assert.NotEqual(t, "done", position)
		for i := range items {
			if key := fmt.Sprintf("%03d", i); key <= position {
				assert.True(t, finished[key], "%s is before position %s but was not scanned", key, position)
			}
		}
	}
}
