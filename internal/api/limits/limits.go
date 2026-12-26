// Package limits holds wire limits shared by the API and its clients.
package limits

import "repass/internal/envelope"

// MaxPartBytes returns the largest upload part the server accepts: 64 sealed
// chunks plus the stream header.
func MaxPartBytes() int64 {
	return envelope.StreamSize(64 * envelope.ChunkSize)
}
