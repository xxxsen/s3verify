package s3verify

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestOfficialSignedStreamingVector(t *testing.T) {
	payload := bytes.Repeat([]byte{'a'}, 65*1024)
	var encoded bytes.Buffer
	encoded.WriteString(
		"10000;chunk-signature=" +
			"ad80c730a21e5b8d04586a2213dd63b9a0e99e0e2307b0ade35a65485a288648\r\n",
	)
	encoded.Write(payload[:64*1024])
	encoded.WriteString("\r\n400;chunk-signature=" +
		"0055627c9e194cb4542bae2aa5492e3c1575bbb81b612b7d234b86a503ef5497\r\n")
	encoded.Write(payload[64*1024:])
	encoded.WriteString("\r\n0;chunk-signature=" +
		"b6c6ea8a5354eaf15b3cb7646744f4275b71ea724fed81ceb9323e279d449df9\r\n\r\n")

	reader := officialStreamingReader(
		&encoded,
		PayloadModeStreamingSigned,
		int64(len(payload)),
		"4f232c4386841ef735655705268965c44a0e4690baa4adea153f7db9fa80a0a9",
		nil,
		make(http.Header),
	)
	actual, err := io.ReadAll(reader)
	if err != nil {
		t.Fatalf("ReadAll() error = %v", err)
	}
	if !bytes.Equal(actual, payload) {
		t.Fatal("decoded payload differs from official vector")
	}
}

func TestOfficialSignedStreamingTrailerVector(t *testing.T) {
	payload := bytes.Repeat([]byte{'a'}, 65*1024)
	var encoded bytes.Buffer
	encoded.WriteString(
		"10000;chunk-signature=" +
			"b474d8862b1487a5145d686f57f013e54db672cee1c953b3010fb58501ef5aa2\r\n",
	)
	encoded.Write(payload[:64*1024])
	encoded.WriteString("\r\n400;chunk-signature=" +
		"1c1344b170168f8e65b41376b44b20fe354e373826ccbbe2c1d40a8cae51e5c7\r\n")
	encoded.Write(payload[64*1024:])
	encoded.WriteString("\r\n0;chunk-signature=" +
		"2ca2aba2005185cf7159c6277faf83795951dd77a3a99e6e65d5c9f85863f992\r\n")
	encoded.WriteString("x-amz-checksum-crc32c:sOO8/Q==\n\r\n")
	encoded.WriteString("x-amz-trailer-signature:" +
		"d81f82fc3505edab99d459891051a732e8730629a2e4a59689829ca17fe2e435\r\n\r\n")

	trailers := make(http.Header)
	reader := officialStreamingReader(
		&encoded,
		PayloadModeStreamingSignedTrailer,
		int64(len(payload)),
		"106e2a8a18243abcf37539882f36619c00e2dfc72633413f02d3b74544bfeb8e",
		[]string{"x-amz-checksum-crc32c"},
		trailers,
	)
	actual, err := io.ReadAll(reader)
	if err != nil {
		t.Fatalf("ReadAll() error = %v", err)
	}
	if !bytes.Equal(actual, payload) {
		t.Fatal("decoded payload differs from official vector")
	}
	if trailers.Get("X-Amz-Checksum-Crc32c") != "sOO8/Q==" {
		t.Fatalf("trailers = %#v", trailers)
	}
}

func TestUnsignedStreamingTrailer(t *testing.T) {
	encoded := strings.NewReader(
		"5\r\nhello\r\n6\r\n world\r\n0\r\n" +
			"x-amz-checksum-sha256:value\r\n\r\n",
	)
	trailers := make(http.Header)
	reader := newStreamingReadCloser(streamingOptions{
		context:       context.Background(),
		body:          io.NopCloser(encoded),
		mode:          PayloadModeStreamingUnsignedTrailer,
		decodedLength: 11,
		trailerNames:  []string{"x-amz-checksum-sha256"},
		trailers:      trailers,
	})
	actual, err := io.ReadAll(reader)
	if err != nil {
		t.Fatalf("ReadAll() error = %v", err)
	}
	if string(actual) != "hello world" {
		t.Fatalf("payload = %q", actual)
	}
	if trailers.Get("X-Amz-Checksum-Sha256") != "value" {
		t.Fatalf("trailers = %#v", trailers)
	}
}

func TestStreamingTamperingAndLengthErrors(t *testing.T) {
	tests := []struct {
		name    string
		encoded string
		length  int64
		code    ErrorCode
	}{
		{
			name: "bad chunk signature",
			encoded: "1;chunk-signature=" + strings.Repeat("0", 64) +
				"\r\na\r\n0;chunk-signature=" + strings.Repeat("0", 64) + "\r\n\r\n",
			length: 1,
			code:   ErrorChunkSignatureMismatch,
		},
		{
			name:    "decoded length too short",
			encoded: "1\r\na\r\n0\r\nx:value\r\n\r\n",
			length:  2,
			code:    ErrorDecodedLengthMismatch,
		},
		{
			name:    "decoded length too long",
			encoded: "2\r\nab\r\n0\r\nx:value\r\n\r\n",
			length:  1,
			code:    ErrorDecodedLengthMismatch,
		},
		{
			name:    "missing trailer",
			encoded: "0\r\n\r\n",
			length:  0,
			code:    ErrorMalformedTrailer,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			mode := PayloadModeStreamingUnsignedTrailer
			names := []string{"x"}
			if test.name == "bad chunk signature" {
				mode = PayloadModeStreamingSigned
				names = nil
			}
			reader := newStreamingReadCloser(streamingOptions{
				context:       context.Background(),
				body:          io.NopCloser(strings.NewReader(test.encoded)),
				mode:          mode,
				decodedLength: test.length,
				timestamp:     "20130524T000000Z",
				scope:         "20130524/us-east-1/s3/aws4_request",
				signingKey:    signingKey(exampleSecretKey, "20130524", "us-east-1", "s3"),
				seedSignature: strings.Repeat("1", 64),
				trailerNames:  names,
				trailers:      make(http.Header),
			})
			_, err := io.ReadAll(reader)
			assertErrorCode(t, err, test.code)
		})
	}
}

func TestStreamingReadsOneByteAtATime(t *testing.T) {
	encoded := strings.NewReader("3\r\nabc\r\n0\r\nx:value\r\n\r\n")
	reader := newStreamingReadCloser(streamingOptions{
		context:       context.Background(),
		body:          io.NopCloser(encoded),
		mode:          PayloadModeStreamingUnsignedTrailer,
		decodedLength: 3,
		trailerNames:  []string{"x"},
		trailers:      make(http.Header),
	})
	var output bytes.Buffer
	buffer := make([]byte, 1)
	for {
		count, err := reader.Read(buffer)
		output.Write(buffer[:count])
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	if output.String() != "abc" {
		t.Fatalf("payload = %q", output.String())
	}
}

func officialStreamingReader(
	encoded *bytes.Buffer,
	mode PayloadMode,
	decodedLength int64,
	seedSignature string,
	trailerNames []string,
	trailers http.Header,
) io.ReadCloser {
	return newStreamingReadCloser(streamingOptions{
		context:       context.Background(),
		body:          io.NopCloser(encoded),
		mode:          mode,
		decodedLength: decodedLength,
		timestamp:     "20130524T000000Z",
		scope:         "20130524/us-east-1/s3/aws4_request",
		signingKey:    signingKey(exampleSecretKey, "20130524", "us-east-1", "s3"),
		seedSignature: seedSignature,
		trailerNames:  trailerNames,
		trailers:      trailers,
	})
}

func FuzzStreamingReaderDoesNotPanic(f *testing.F) {
	f.Add([]byte("0\r\nx:value\r\n\r\n"), int64(0))
	f.Add([]byte("1\r\na\r\n0\r\nx:value\r\n\r\n"), int64(1))
	f.Fuzz(func(f *testing.T, encoded []byte, decodedLength int64) {
		if len(encoded) > 128<<10 || decodedLength < 0 || decodedLength > 128<<10 {
			f.Skip()
		}
		reader := newStreamingReadCloser(streamingOptions{
			context:       context.Background(),
			body:          io.NopCloser(bytes.NewReader(encoded)),
			mode:          PayloadModeStreamingUnsignedTrailer,
			decodedLength: decodedLength,
			trailerNames:  []string{"x"},
			trailers:      make(http.Header),
		})
		_, _ = io.Copy(io.Discard, reader)
		_ = reader.Close()
	})
}
