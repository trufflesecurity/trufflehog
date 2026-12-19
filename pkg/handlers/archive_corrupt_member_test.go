package handlers

import (
	"archive/zip"
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/trufflesecurity/trufflehog/v3/pkg/context"
)

// TestArchiveHandlerContinuesAfterCorruptedZipMember verifies that a checksum
// failure in an earlier ZIP entry is surfaced as ErrProcessingWarning without
// aborting extraction of subsequent intact members in the same archive.
func TestArchiveHandlerContinuesAfterCorruptedZipMember(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)

	badHeader := &zip.FileHeader{
		Name:   "bad.txt",
		Method: zip.Store,
	}
	wBad, err := zw.CreateHeader(badHeader)
	require.NoError(t, err)
	badPayload := []byte("CORRUPT_TARGET_PAYLOAD_BYTES")
	_, err = wBad.Write(badPayload)
	require.NoError(t, err)

	wGood, err := zw.Create("intact.txt")
	require.NoError(t, err)
	const intactText = "INTACT_MEMBER_PAYLOAD_5403"
	_, err = wGood.Write([]byte(intactText))
	require.NoError(t, err)

	require.NoError(t, zw.Close())

	// Flip a byte inside the stored bad.txt payload so its CRC32 fails on read
	// while leaving the ZIP directory and intact.txt completely valid.
	raw := buf.Bytes()
	idx := bytes.Index(raw, badPayload)
	require.Greater(t, idx, 0)
	raw[idx] ^= 0xFF

	ctx := context.Background()
	fReader, err := newFileReader(ctx, io.NopCloser(bytes.NewReader(raw)))
	require.NoError(t, err)
	ch := newArchiveHandler().HandleFile(ctx, fReader)

	var (
		gotWarning bool
		gotIntact  bool
	)
	for item := range ch {
		if item.Err != nil && errors.Is(item.Err, ErrProcessingWarning) && strings.Contains(item.Err.Error(), "bad.txt") {
			gotWarning = true
		}
		if strings.Contains(string(item.Data), intactText) {
			gotIntact = true
		}
	}

	require.True(t, gotWarning, "corrupted member must emit an ErrProcessingWarning")
	require.True(t, gotIntact, "intact member following a corrupted member must still be scanned")
}
