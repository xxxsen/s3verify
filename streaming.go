package s3verify

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"net/http"
	"strconv"
	"strings"
)

const maxStreamingLineLength = 8 << 10

type streamingOptions struct {
	context       context.Context
	body          io.ReadCloser
	mode          PayloadMode
	decodedLength int64
	timestamp     string
	scope         string
	signingKey    []byte
	seedSignature string
	trailerNames  []string
	trailers      http.Header
}

type streamingReadCloser struct {
	options streamingOptions
	reader  *bufio.Reader

	previousSignature string
	chunkHash         hash.Hash
	chunkSignature    string
	chunkRemaining    int64
	decoded           int64
	done              bool
	failure           error
}

func newStreamingReadCloser(options streamingOptions) io.ReadCloser {
	return &streamingReadCloser{
		options:           options,
		reader:            bufio.NewReaderSize(options.body, maxStreamingLineLength),
		previousSignature: options.seedSignature,
		chunkHash:         sha256.New(),
	}
}

func (r *streamingReadCloser) Read(buffer []byte) (int, error) {
	if len(buffer) == 0 {
		return 0, nil
	}
	if err := r.prepareRead(); err != nil {
		return 0, err
	}
	count, err := r.readChunkBytes(buffer)
	if err != nil {
		return count, err
	}
	return count, r.completeDataChunk()
}

func (r *streamingReadCloser) prepareRead() error {
	if r.failure != nil {
		return r.failure
	}
	if r.done {
		return io.EOF
	}
	if err := r.options.context.Err(); err != nil {
		r.failure = fmt.Errorf("request context: %w", err)
		return r.failure
	}
	if r.chunkRemaining != 0 {
		return nil
	}
	err := r.beginChunk()
	if errors.Is(err, io.EOF) {
		r.done = true
		return io.EOF
	}
	if err != nil {
		r.failure = err
		return err
	}
	return nil
}

func (r *streamingReadCloser) readChunkBytes(buffer []byte) (int, error) {
	wanted := min(int64(len(buffer)), r.chunkRemaining)
	count, err := io.ReadFull(r.reader, buffer[:wanted])
	if count > 0 {
		r.chunkRemaining -= int64(count)
		r.decoded += int64(count)
		_, _ = r.chunkHash.Write(buffer[:count])
	}
	if err != nil {
		r.failure = verifyError(ErrorMalformedChunk)
		return count, r.failure
	}
	return count, nil
}

func (r *streamingReadCloser) completeDataChunk() error {
	if r.chunkRemaining != 0 {
		return nil
	}
	if err := r.finishDataChunk(); err != nil {
		r.failure = err
		return err
	}
	if r.decoded != r.options.decodedLength {
		return nil
	}
	err := r.beginChunk()
	if errors.Is(err, io.EOF) {
		r.done = true
		return io.EOF
	}
	if err == nil {
		err = verifyError(ErrorDecodedLengthMismatch)
	}
	r.failure = err
	return err
}

func (r *streamingReadCloser) beginChunk() error {
	line, err := r.readCRLFLine(ErrorMalformedChunk)
	if err != nil {
		return err
	}
	size, signature, err := r.parseChunkHeader(line)
	if err != nil {
		return err
	}
	if size > r.options.decodedLength-r.decoded {
		return verifyError(ErrorDecodedLengthMismatch)
	}
	r.chunkRemaining = size
	r.chunkSignature = signature
	r.chunkHash.Reset()
	if size != 0 {
		return nil
	}
	return r.finishStream()
}

func (r *streamingReadCloser) finishStream() error {
	if r.decoded != r.options.decodedLength {
		return verifyError(ErrorDecodedLengthMismatch)
	}
	if err := r.verifyCurrentChunk(); err != nil {
		return err
	}

	switch r.options.mode {
	case PayloadModeStreamingSignedTrailer:
		if err := r.readSignedTrailers(); err != nil {
			return err
		}
	case PayloadModeStreamingUnsignedTrailer:
		if err := r.readUnsignedTrailers(); err != nil {
			return err
		}
	case PayloadModeStreamingSigned:
		if err := r.expectCRLF(ErrorMalformedChunk); err != nil {
			return err
		}
	case PayloadModeSigned, PayloadModeUnsigned:
		return verifyError(ErrorUnsupportedPayloadMode)
	}
	if _, err := r.reader.ReadByte(); !errors.Is(err, io.EOF) {
		return verifyError(ErrorMalformedChunk)
	}
	return io.EOF
}

func (r *streamingReadCloser) parseChunkHeader(line string) (int64, string, error) {
	sizeText, signature, err := r.chunkHeaderParts(line)
	if err != nil {
		return 0, "", err
	}
	size, err := parseChunkSize(sizeText)
	if err != nil {
		return 0, "", err
	}
	return size, signature, nil
}

func (r *streamingReadCloser) chunkHeaderParts(line string) (string, string, error) {
	switch r.options.mode {
	case PayloadModeStreamingSigned, PayloadModeStreamingSignedTrailer:
		sizeText, extension, found := strings.Cut(line, ";")
		if !found || strings.Contains(extension, ";") {
			return "", "", verifyError(ErrorMalformedChunk)
		}
		signature, found := strings.CutPrefix(extension, "chunk-signature=")
		if !found || !isLowerHex64(signature) {
			return "", "", verifyError(ErrorMalformedChunk)
		}
		return sizeText, signature, nil
	case PayloadModeStreamingUnsignedTrailer:
		if strings.Contains(line, ";") {
			return "", "", verifyError(ErrorMalformedChunk)
		}
		return line, "", nil
	case PayloadModeSigned, PayloadModeUnsigned:
		return "", "", verifyError(ErrorUnsupportedPayloadMode)
	}
	return "", "", verifyError(ErrorUnsupportedPayloadMode)
}

func parseChunkSize(sizeText string) (int64, error) {
	if sizeText == "" || len(sizeText) > 16 {
		return 0, verifyError(ErrorMalformedChunk)
	}
	for i := range len(sizeText) {
		if !isLowerHexCharacter(sizeText[i]) {
			return 0, verifyError(ErrorMalformedChunk)
		}
	}
	if len(sizeText) > 1 && sizeText[0] == '0' {
		return 0, verifyError(ErrorMalformedChunk)
	}
	size, err := strconv.ParseInt(sizeText, 16, 64)
	if err != nil || size < 0 {
		return 0, verifyError(ErrorMalformedChunk)
	}
	return size, nil
}

func (r *streamingReadCloser) finishDataChunk() error {
	if err := r.expectCRLF(ErrorMalformedChunk); err != nil {
		return err
	}
	return r.verifyCurrentChunk()
}

func (r *streamingReadCloser) verifyCurrentChunk() error {
	if r.options.mode != PayloadModeStreamingSigned &&
		r.options.mode != PayloadModeStreamingSignedTrailer {
		return nil
	}
	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256-PAYLOAD",
		r.options.timestamp,
		r.options.scope,
		r.previousSignature,
		emptySHA256,
		hex.EncodeToString(r.chunkHash.Sum(nil)),
	}, "\n")
	expected := signatureFor(r.options.signingKey, stringToSign)
	actual, err := hex.DecodeString(r.chunkSignature)
	if err != nil || !hmac.Equal(expected, actual) {
		return verifyError(ErrorChunkSignatureMismatch)
	}
	r.previousSignature = r.chunkSignature
	return nil
}

func (r *streamingReadCloser) readUnsignedTrailers() error {
	values := make(http.Header, len(r.options.trailerNames))
	index := 0
	for {
		line, err := r.readCRLFLine(ErrorMalformedTrailer)
		if err != nil {
			return err
		}
		if line == "" {
			break
		}
		if index >= len(r.options.trailerNames) {
			return verifyError(ErrorMalformedTrailer)
		}
		name, value, ok := strings.Cut(line, ":")
		if !ok || name != r.options.trailerNames[index] {
			return verifyError(ErrorMalformedTrailer)
		}
		normalized, valid := normalizeHeaderValue(value)
		if !valid || normalized != value {
			return verifyError(ErrorMalformedTrailer)
		}
		values[name] = []string{value}
		index++
	}
	if index != len(r.options.trailerNames) {
		return verifyError(ErrorMalformedTrailer)
	}
	copyVerifiedTrailers(r.options.trailers, values)
	return nil
}

func (r *streamingReadCloser) readSignedTrailers() error {
	values, trailerHash, err := r.readSignedTrailerValues()
	if err != nil {
		return err
	}
	if err := r.verifyTrailerSignature(trailerHash); err != nil {
		return err
	}
	copyVerifiedTrailers(r.options.trailers, values)
	return nil
}

func (r *streamingReadCloser) readSignedTrailerValues() (http.Header, []byte, error) {
	values := make(http.Header, len(r.options.trailerNames))
	hasher := sha256.New()
	for _, expectedName := range r.options.trailerNames {
		line, terminal, err := r.readLFOrCRLFTerminatedLine()
		if err != nil || terminal {
			return nil, nil, verifyError(ErrorMalformedTrailer)
		}
		value, err := parseTrailerLine(line, expectedName)
		if err != nil {
			return nil, nil, err
		}
		_, _ = hasher.Write([]byte(line + "\n"))
		values[expectedName] = []string{value}
	}
	_, terminal, err := r.readLFOrCRLFTerminatedLine()
	if err != nil || !terminal {
		return nil, nil, verifyError(ErrorMalformedTrailer)
	}
	return values, hasher.Sum(nil), nil
}

func parseTrailerLine(line, expectedName string) (string, error) {
	name, value, ok := strings.Cut(line, ":")
	if !ok || name != expectedName {
		return "", verifyError(ErrorMalformedTrailer)
	}
	normalized, valid := normalizeHeaderValue(value)
	if !valid || normalized != value {
		return "", verifyError(ErrorMalformedTrailer)
	}
	return value, nil
}

func (r *streamingReadCloser) verifyTrailerSignature(trailerHash []byte) error {
	signatureLine, err := r.readCRLFLine(ErrorMalformedTrailer)
	if err != nil {
		return err
	}
	const prefix = "x-amz-trailer-signature:"
	if !strings.HasPrefix(signatureLine, prefix) {
		return verifyError(ErrorMalformedTrailer)
	}
	signature := strings.TrimPrefix(signatureLine, prefix)
	if !isLowerHex64(signature) {
		return verifyError(ErrorMalformedTrailer)
	}
	if err := r.expectCRLF(ErrorMalformedTrailer); err != nil {
		return err
	}
	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256-TRAILER",
		r.options.timestamp,
		r.options.scope,
		r.previousSignature,
		hex.EncodeToString(trailerHash),
	}, "\n")
	expected := signatureFor(r.options.signingKey, stringToSign)
	actual, decodeErr := hex.DecodeString(signature)
	if decodeErr != nil || !hmac.Equal(expected, actual) {
		return verifyError(ErrorTrailerSignatureMismatch)
	}
	return nil
}

func (r *streamingReadCloser) readLFOrCRLFTerminatedLine() (string, bool, error) {
	buffer := make([]byte, 0, 128)
	for len(buffer) <= maxStreamingLineLength {
		ch, err := r.reader.ReadByte()
		if err != nil {
			return "", false, verifyError(ErrorMalformedTrailer)
		}
		switch ch {
		case '\n':
			return string(buffer), false, nil
		case '\r':
			next, err := r.reader.ReadByte()
			if err != nil || next != '\n' {
				return "", false, verifyError(ErrorMalformedTrailer)
			}
			if len(buffer) != 0 {
				return "", false, verifyError(ErrorMalformedTrailer)
			}
			return "", true, nil
		default:
			if ch < 0x20 || ch == 0x7f {
				return "", false, verifyError(ErrorMalformedTrailer)
			}
			buffer = append(buffer, ch)
		}
	}
	return "", false, verifyError(ErrorMalformedTrailer)
}

func (r *streamingReadCloser) readCRLFLine(code ErrorCode) (string, error) {
	line, err := r.reader.ReadSlice('\n')
	if err != nil || len(line) < 2 || len(line) > maxStreamingLineLength ||
		!bytes.HasSuffix(line, []byte("\r\n")) {
		return "", verifyError(code)
	}
	return string(line[:len(line)-2]), nil
}

func (r *streamingReadCloser) expectCRLF(code ErrorCode) error {
	var ending [2]byte
	if _, err := io.ReadFull(r.reader, ending[:]); err != nil ||
		ending != [2]byte{'\r', '\n'} {
		return verifyError(code)
	}
	return nil
}

func copyVerifiedTrailers(destination, source http.Header) {
	for name, values := range source {
		destination[http.CanonicalHeaderKey(name)] = append([]string(nil), values...)
	}
}

func (r *streamingReadCloser) Close() error {
	if err := r.options.body.Close(); err != nil {
		return fmt.Errorf("close request body: %w", err)
	}
	return nil
}
