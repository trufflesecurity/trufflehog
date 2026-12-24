package handlers

import (
	"errors"
	"fmt"
	"io"
	"time"

	"pault.ag/go/debian/deb"

	"github.com/trufflesecurity/trufflehog/v3/pkg/common"
	logContext "github.com/trufflesecurity/trufflehog/v3/pkg/context"
	"github.com/trufflesecurity/trufflehog/v3/pkg/feature"
)

// arHandler handles AR archive formats.
type arHandler struct{ *defaultHandler }

// newARHandler creates an arHandler.
func newARHandler() *arHandler {
	return &arHandler{defaultHandler: newDefaultHandler(arHandlerType)}
}

// HandleFile processes AR formatted files and returns a channel of DataOrErr.
// Fatal errors that will terminate processing include:
// - Context cancellation
// - Context deadline exceeded
// - Errors loading the AR file
// - Panics during processing (recovered and returned as fatal errors)
//
// Non-fatal errors that will be logged but allow processing to continue include:
// - AR entries exceeding the maximum size limit
// - Errors creating readers for individual AR entries
// - Errors extracting or handling content within AR entries
func (h *arHandler) HandleFile(ctx logContext.Context, input fileReader) chan DataOrErr {
	dataOrErrChan := make(chan DataOrErr, defaultBufferSize)

	if feature.ForceSkipArchives.Load() {
		_ = input.Close()
		close(dataOrErrChan)
		return dataOrErrChan
	}

	go func() {
		defer close(dataOrErrChan)
		defer func() { _ = input.Close() }()

		// Defer a panic recovery to handle any panics that occur during the AR processing.
		defer func() {
			if r := recover(); r != nil {
				panicErr := recoveredPanicError(ctx, r, "Panic occurred when handling ar archive")
				_ = common.CancellableWrite(ctx, dataOrErrChan, DataOrErr{
					Err: fmt.Errorf("%w: panic error: %v", ErrProcessingFatal, panicErr),
				})
			}
		}()

		start := time.Now()
		arReader, err := deb.LoadAr(input)
		if err != nil {
			_ = common.CancellableWrite(ctx, dataOrErrChan, DataOrErr{
				Err: fmt.Errorf("%w: loading AR error: %v", ErrProcessingFatal, err),
			})
			return
		}

		err = h.processARFiles(ctx, arReader, dataOrErrChan)
		if err == nil {
			h.metrics.incFilesProcessed()
		}

		// Update the metrics for the file processing and handle any errors.
		h.measureLatencyAndHandleErrors(ctx, start, err, dataOrErrChan)
	}()

	return dataOrErrChan
}

func (h *arHandler) processARFiles(ctx logContext.Context, reader *deb.Ar, dataOrErrChan chan DataOrErr) error {
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
			arEntry, err := reader.Next()
			if err != nil {
				if errors.Is(err, io.EOF) {
					ctx.Logger().V(3).Info("AR archive fully processed")
					return nil
				}
				return fmt.Errorf("error reading AR payload: %w", err)
			}

			fileSize := arEntry.Size
			fileCtx := logContext.WithValues(ctx, "filename", arEntry.Name, "size", fileSize)

			if int(fileSize) > maxSize {
				fileCtx.Logger().V(2).Info("skipping file: size exceeds max allowed", "limit", maxSize)
				h.metrics.incFilesSkipped()
				continue
			}

			if err := h.processARFile(fileCtx, arEntry.Data, dataOrErrChan); err != nil {
				h.metrics.incErrors()
				if writeErr := common.CancellableWrite(ctx, dataOrErrChan, DataOrErr{
					Err: fmt.Errorf("%w: error handling archive content in AR: %v", ErrProcessingWarning, err),
				}); writeErr != nil {
					return writeErr
				}
				continue
			}

			h.metrics.incFilesProcessed()
			h.metrics.observeFileSize(fileSize)
		}
	}
}

// processARFile handles one AR member. Members that are archives or compressed
// streams, such as data.tar.xz in a Debian package, are extracted the same way
// as files nested in other archives.
func (h *arHandler) processARFile(ctx logContext.Context, data io.Reader, dataOrErrChan chan DataOrErr) (err error) {
	// Archive libraries can panic on malformed input. Recover so that only this
	// member is skipped.
	defer func() {
		if r := recover(); r != nil {
			err = recoveredPanicError(ctx, r, "Panic occurred when handling ar member")
		}
	}()

	rdr, err := newFileReader(ctx, data)
	if err != nil {
		if errors.Is(err, ErrEmptyReader) {
			ctx.Logger().V(5).Info("empty reader, skipping file")
			return nil
		}
		return fmt.Errorf("error creating reader for AR member: %w", err)
	}
	defer func() { _ = rdr.Close() }()

	// The member is one level below the AR file itself.
	archive := &archiveHandler{defaultHandler: h.defaultHandler}
	return archive.openArchive(ctx, 1, rdr, dataOrErrChan)
}
