package s3verify

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
)

type contextReadCloser struct {
	context context.Context
	body    io.ReadCloser
}

func newContextReadCloser(ctx context.Context, body io.ReadCloser) io.ReadCloser {
	return &contextReadCloser{context: ctx, body: body}
}

func (r *contextReadCloser) Read(buffer []byte) (int, error) {
	if err := r.context.Err(); err != nil {
		return 0, fmt.Errorf("request context: %w", err)
	}
	count, err := r.body.Read(buffer)
	if errors.Is(err, io.EOF) {
		return count, io.EOF
	}
	if err != nil {
		return count, fmt.Errorf("read request body: %w", err)
	}
	return count, nil
}

func (r *contextReadCloser) Close() error {
	if err := r.body.Close(); err != nil {
		return fmt.Errorf("close request body: %w", err)
	}
	return nil
}

type hashReadCloser struct {
	context  context.Context
	body     io.ReadCloser
	hash     hash.Hash
	expected []byte
	done     bool
	failure  error
}

func newHashReadCloser(
	ctx context.Context,
	body io.ReadCloser,
	expectedHex string,
) io.ReadCloser {
	expected, _ := hex.DecodeString(expectedHex)
	return &hashReadCloser{
		context:  ctx,
		body:     body,
		hash:     sha256.New(),
		expected: expected,
	}
}

func (r *hashReadCloser) Read(buffer []byte) (int, error) {
	if r.failure != nil {
		return 0, r.failure
	}
	if r.done {
		return 0, io.EOF
	}
	if err := r.context.Err(); err != nil {
		r.failure = fmt.Errorf("request context: %w", err)
		return 0, r.failure
	}
	count, err := r.body.Read(buffer)
	if count > 0 {
		_, _ = r.hash.Write(buffer[:count])
	}
	if !errors.Is(err, io.EOF) {
		if err != nil {
			r.failure = fmt.Errorf("read request body: %w", err)
			err = r.failure
		}
		return count, err
	}
	if !hmac.Equal(r.hash.Sum(nil), r.expected) {
		r.failure = verifyError(ErrorPayloadHashMismatch)
		return count, r.failure
	}
	r.done = true
	return count, io.EOF
}

func (r *hashReadCloser) Close() error {
	if err := r.body.Close(); err != nil {
		return fmt.Errorf("close request body: %w", err)
	}
	return nil
}
