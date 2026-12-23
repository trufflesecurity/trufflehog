package sources

import (
	"sync"
	"time"

	"github.com/trufflesecurity/trufflehog/v3/pkg/context"
)

const unitTrackerSaveInterval = time.Second

// UnitTracker saves how far the scan of one unit got, so a cancelled scan can
// resume. Items can finish out of order. A resume can repeat items, never skip one.
type UnitTracker struct {
	ctx      context.Context
	progress *Progress
	unitID   string
	encode   func(key string) string

	mu       sync.Mutex
	pending  []*trackedItem // Started items the position has not passed, in order.
	position string
	changed  bool // The position moved since the last save.
	lastSave time.Time
	timer    *time.Timer
	ended    bool
}

type trackedItem struct {
	key  string
	done bool
}

// NewUnitTracker tracks unitID until ctx is cancelled. encode turns an item's key
// into the resume info to save. A nil encode saves the key as it is.
func NewUnitTracker(
	ctx context.Context,
	progress *Progress,
	unitID string,
	encode func(key string) string,
) *UnitTracker {
	if encode == nil {
		encode = func(key string) string { return key }
	}
	return &UnitTracker{ctx: ctx, progress: progress, unitID: unitID, encode: encode}
}

// Start must be called in the order a resumed scan lists items. Call finish when
// the item's scan returns, even with an error. After a cancel it does nothing,
// because the item may be half read.
func (t *UnitTracker) Start(key string) (finish func()) {
	item := &trackedItem{key: key}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.pending = append(t.pending, item)
	return func() { t.finish(item) }
}

func (t *UnitTracker) finish(item *trackedItem) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.ctx.Err() != nil {
		return
	}
	item.done = true
	for len(t.pending) > 0 && t.pending[0].done {
		t.position = t.pending[0].key
		t.pending = t.pending[1:]
		t.changed = true
	}
	t.saveSoon()
}

// End saves the final state. Call it once every item's scan has returned. A
// complete unit saves doneMarker, or clears its entry when that is empty. A unit
// that is not complete, or was cancelled, keeps its position.
func (t *UnitTracker) End(complete bool, doneMarker string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.ended = true
	if t.timer != nil {
		t.timer.Stop()
	}
	switch {
	case !complete || t.ctx.Err() != nil:
		t.save()
	case doneMarker == "":
		t.progress.ClearEncodedResumeInfoFor(t.unitID)
	default:
		t.progress.SetEncodedResumeInfoFor(t.unitID, doneMarker)
	}
}

// saveSoon saves now, or by timer once the interval since the last save is over,
// so a slow next item does not hold back the save. The caller must hold mu.
func (t *UnitTracker) saveSoon() {
	wait := unitTrackerSaveInterval - time.Since(t.lastSave)
	if wait <= 0 {
		t.save()
		return
	}
	if !t.changed || t.timer != nil {
		return
	}
	t.timer = time.AfterFunc(wait, func() {
		t.mu.Lock()
		defer t.mu.Unlock()
		t.timer = nil
		if !t.ended {
			t.save()
		}
	})
}

// save stores the position if it moved. The caller must hold mu.
func (t *UnitTracker) save() {
	if !t.changed {
		return
	}
	t.progress.SetEncodedResumeInfoFor(t.unitID, t.encode(t.position))
	t.changed = false
	t.lastSave = time.Now()
}
