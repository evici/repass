package envelope

import (
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"io"
	"math"
)

// File stream layout: header = version | nonce_prefix(7), then chunks of
// ChunkSize plaintext bytes (the last may be shorter, possibly empty), each
// sealed with nonce = prefix | u32be(counter) | last(0|1) and AAD = header.

const (
	headerSize = 8
	overhead   = 16
)

// StreamSize returns the length of the file stream that encrypts n plaintext
// bytes: the header plus one tag per chunk, with at least one (possibly empty) chunk.
func StreamSize(n int64) int64 {
	chunks := max(1, (n+ChunkSize-1)/ChunkSize)
	return headerSize + n + overhead*chunks
}

var errTooManyChunks = errors.New("envelope: stream too long")

type streamWriter struct {
	aead    cipher.AEAD
	w       io.Writer
	header  [headerSize]byte
	counter uint32
	buf     []byte // pending plaintext, at most ChunkSize
	closed  bool
	err     error // result of the final flush, returned by every Close
}

// NewWriter returns a writer that encrypts a file stream into w. Close must be
// called to emit the final chunk; it does not close w.
func (ks Keys) NewWriter(rand io.Reader, w io.Writer) (io.WriteCloser, error) {
	sw := &streamWriter{aead: gcm(ks.file), w: w, buf: make([]byte, 0, ChunkSize)}
	sw.header[0] = version
	if _, err := io.ReadFull(rand, sw.header[1:]); err != nil {
		return nil, err
	}
	if _, err := w.Write(sw.header[:]); err != nil {
		return nil, err
	}
	return sw, nil
}

func (sw *streamWriter) nonce(last bool) []byte {
	n := make([]byte, 12)
	copy(n, sw.header[1:])
	binary.BigEndian.PutUint32(n[7:11], sw.counter)
	if last {
		n[11] = 1
	}
	return n
}

func (sw *streamWriter) flush(last bool) error {
	ct := sw.aead.Seal(nil, sw.nonce(last), sw.buf, sw.header[:])
	if _, err := sw.w.Write(ct); err != nil {
		return err
	}
	if sw.counter == math.MaxUint32 {
		return errTooManyChunks
	}
	sw.counter++
	sw.buf = sw.buf[:0]
	return nil
}

func (sw *streamWriter) Write(p []byte) (int, error) {
	if sw.closed {
		return 0, errors.New("envelope: write after close")
	}
	n := 0
	for len(p) > 0 {
		// A full buffer is flushed only once more data arrives, so the final
		// chunk is always the one marked last.
		if len(sw.buf) == ChunkSize {
			if err := sw.flush(false); err != nil {
				return n, err
			}
		}
		k := copy(sw.buf[len(sw.buf):ChunkSize], p)
		sw.buf = sw.buf[:len(sw.buf)+k]
		p, n = p[k:], n+k
	}
	return n, nil
}

func (sw *streamWriter) Close() error {
	if !sw.closed {
		sw.closed = true
		sw.err = sw.flush(true)
	}
	return sw.err
}

type streamReader struct {
	aead    cipher.AEAD
	r       io.Reader
	header  [headerSize]byte
	counter uint32
	ct      []byte // ciphertext of the current chunk plus up to one look-ahead byte
	plain   []byte // decrypted bytes not yet returned
	done    bool
	err     error
}

// NewReader returns a reader that decrypts a file stream. Each chunk is
// authenticated before its bytes are returned; truncation, reordering and
// trailing data surface as ErrDecrypt at the point they are detected, so
// callers must discard output unless reading ends with io.EOF.
func (ks Keys) NewReader(r io.Reader) (io.Reader, error) {
	sr := &streamReader{aead: gcm(ks.file), r: r, ct: make([]byte, 0, ChunkSize+overhead+1)}
	if _, err := io.ReadFull(r, sr.header[:]); err != nil || sr.header[0] != version {
		return nil, ErrMalformed
	}
	return sr, nil
}

func (sr *streamReader) Read(p []byte) (int, error) {
	for len(sr.plain) == 0 {
		if sr.err != nil {
			return 0, sr.err
		}
		if sr.done {
			return 0, io.EOF
		}
		sr.err = sr.next()
	}
	n := copy(p, sr.plain)
	sr.plain = sr.plain[n:]
	return n, nil
}

// next decrypts one chunk. A chunk is last exactly when no ciphertext follows it.
func (sr *streamReader) next() error {
	const full = ChunkSize + overhead
	// Fill up to one full chunk plus one look-ahead byte.
	for len(sr.ct) < full+1 {
		n, err := sr.r.Read(sr.ct[len(sr.ct) : full+1])
		sr.ct = sr.ct[:len(sr.ct)+n]
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
	}
	last := len(sr.ct) <= full
	size := min(len(sr.ct), full)
	nonce := make([]byte, 12)
	copy(nonce, sr.header[1:])
	binary.BigEndian.PutUint32(nonce[7:11], sr.counter)
	if last {
		nonce[11] = 1
	}
	plain, err := sr.aead.Open(nil, nonce, sr.ct[:size], sr.header[:])
	if err != nil {
		return ErrDecrypt
	}
	if sr.counter == math.MaxUint32 && !last {
		return errTooManyChunks
	}
	sr.counter++
	sr.ct = sr.ct[:copy(sr.ct, sr.ct[size:])]
	sr.plain = plain
	sr.done = last
	return nil
}
