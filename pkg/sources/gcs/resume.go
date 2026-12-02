package gcs

import (
	"encoding/json"
	"sync"
	"time"

	"github.com/trufflesecurity/trufflehog/v3/pkg/context"
)

// bucketCheckpoint is what ChunkUnit saves for one bucket, under its unit ID.
type bucketCheckpoint struct {
	// Watermark is an object name. Every object that sorts before it has been
	// scanned, so a resumed scan lists from it.
	Watermark string `json:"watermark,omitempty"`
	// Done marks a bucket scanned to the end, so a restarted job skips it.
	// Clearing the checkpoint instead would not work: an empty one means
	// start the bucket over.
	Done bool `json:"done,omitempty"`
}

// bucketResume tracks how far ChunkUnit got through one bucket, so a restarted
// job skips objects it already scanned.
//
// GCS lists objects in lexicographic order by name, and a listing can start at
// a given name. Objects are scanned concurrently and finish out of order, so
// the watermark is the first object, in listing order, whose scan has not
// finished. When none is in flight it is the last object scanned, which a
// resumed scan lists again. Objects past the watermark may be scanned twice,
// but none are missed.
//
// Progress is saved at most once a second and when the unit returns, not as
// each object finishes, since each save encodes the resume info of every unit
// in the job.
type bucketResume struct {
	mu         sync.Mutex
	checkpoint bucketCheckpoint
	// pending holds the objects started and not yet passed by the watermark,
	// in listing order. finished marks the ones among them that are done.
	pending  []string
	finished map[string]bool
	// last is the last object started. unordered is set once the listing
	// turns out not to be in name order.
	last      string
	unordered bool
	changed   bool
	lastSave  time.Time
	save      func(encoded string)
}

// newBucketResume loads a saved checkpoint. A checkpoint that can't be read
// starts the bucket over rather than risk skipping objects.
func newBucketResume(encoded string, save func(encoded string)) *bucketResume {
	r := &bucketResume{finished: make(map[string]bool), save: save}
	if encoded == "" {
		return r
	}

	var cp bucketCheckpoint
	if err := json.Unmarshal([]byte(encoded), &cp); err != nil {
		return r
	}
	r.checkpoint = cp
	return r
}

func (r *bucketResume) done() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.checkpoint.Done
}

// startOffset returns the object to list from, or "" to list the whole bucket.
func (r *bucketResume) startOffset() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.checkpoint.Watermark
}

// start records that an object is about to be scanned. It must be called in
// listing order, before the object's scan begins. GCS guarantees name order,
// but if it ever breaks, the watermark is cleared and stays unset, so a
// restart lists the bucket from the top instead of skipping objects.
func (r *bucketResume) start(ctx context.Context, name string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.unordered {
		return
	}
	if r.last != "" && name <= r.last {
		r.unordered = true
		r.pending = nil
		r.finished = nil
		r.checkpoint.Watermark = ""
		r.changed = true
		r.saveLocked()
		ctx.Logger().Info("GCS is not listing objects in name order, so this bucket will not resume partway",
			"object", name)
		return
	}
	r.last = name
	r.pending = append(r.pending, name)
}

// finish records that an object's scan ended, whether or not it could be
// read. It must not be called for an object whose scan was cut short by
// cancellation, so the watermark never passes an object that was not fully
// scanned.
func (r *bucketResume) finish(name string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.unordered {
		return
	}
	r.finished[name] = true
	for len(r.pending) > 0 && r.finished[r.pending[0]] {
		delete(r.finished, r.pending[0])
		r.pending = r.pending[1:]
	}

	watermark := r.last
	if len(r.pending) > 0 {
		watermark = r.pending[0]
	}
	if watermark != r.checkpoint.Watermark {
		r.checkpoint.Watermark = watermark
		r.changed = true
	}
	if time.Since(r.lastSave) >= time.Second {
		r.saveLocked()
	}
}

// flush saves the progress made since the last save.
func (r *bucketResume) flush() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.saveLocked()
}

// markDone records that the whole bucket was scanned.
func (r *bucketResume) markDone() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.checkpoint = bucketCheckpoint{Done: true}
	r.changed = true
	r.saveLocked()
}

// saveLocked saves the checkpoint if it changed. It runs under mu, so saves
// land in the order the checkpoint changed.
func (r *bucketResume) saveLocked() {
	if !r.changed {
		return
	}
	encoded, err := json.Marshal(r.checkpoint)
	if err != nil {
		return
	}
	r.save(string(encoded))
	r.changed = false
	r.lastSave = time.Now()
}
