package s3verify

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsv4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
)

var (
	exampleAccessKey = strings.Join([]string{"AKIAIOSF", "ODNN7EXAMPLE"}, "")
	exampleSecretKey = strings.Join(
		[]string{"wJalrXUtnFEMI/K7MDENG/", "bPxRfiCYEXAMPLEKEY"},
		"",
	)
)

var exampleTime = time.Date(2013, 5, 24, 0, 0, 0, 0, time.UTC)

type staticProvider struct {
	credential Credential
	err        error
}

func (p staticProvider) LookupCredential(
	_ context.Context,
	accessKeyID string,
) (Credential, bool, error) {
	if p.err != nil {
		return Credential{}, false, p.err
	}
	return p.credential, p.credential.AccessKeyID == accessKeyID, nil
}

func newExampleVerifier(t *testing.T) *Verifier {
	t.Helper()
	verifier, err := New(staticProvider{credential: Credential{
		AccessKeyID:     exampleAccessKey,
		SecretAccessKey: exampleSecretKey,
	}}, Options{
		Region:        "us-east-1",
		Service:       "s3",
		MaxClockSkew:  15 * time.Minute,
		MaxPresignTTL: 7 * 24 * time.Hour,
		Now:           func() time.Time { return exampleTime },
	})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	return verifier
}

func TestOfficialHeaderGetVector(t *testing.T) {
	request, err := http.NewRequestWithContext(
		context.Background(),
		http.MethodGet,
		"https://examplebucket.s3.amazonaws.com/test.txt",
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Range", "bytes=0-9")
	request.Header.Set("X-Amz-Content-Sha256", emptySHA256)
	request.Header.Set("X-Amz-Date", "20130524T000000Z")
	request.Header.Set(
		"Authorization",
		"AWS4-HMAC-SHA256 "+
			"Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, "+
			"SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, "+
			"Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41",
	)

	result, err := newExampleVerifier(t).Verify(context.Background(), request)
	if err != nil {
		t.Fatalf("Verify() error = %v", err)
	}
	if result.AuthMode != AuthModeHeader || result.PayloadMode != PayloadModeSigned || result.Region != "us-east-1" {
		t.Fatalf("unexpected modes or region: %#v", result)
	}
	body, err := io.ReadAll(result.Body)
	if err != nil {
		t.Fatalf("ReadAll() error = %v", err)
	}
	if len(body) != 0 {
		t.Fatalf("body = %q, want empty", body)
	}
}

func TestOfficialHeaderPutVector(t *testing.T) {
	payload := []byte("Welcome to Amazon S3.")
	request, err := http.NewRequestWithContext(
		context.Background(),
		http.MethodPut,
		"https://examplebucket.s3.amazonaws.com/test%24file.text",
		bytes.NewReader(payload),
	)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Date", "Fri, 24 May 2013 00:00:00 GMT")
	request.Header.Set(
		"X-Amz-Content-Sha256",
		"44ce7dd67c959e0d3524ffac1771dfbba87d2b6b4b4e99e42034a8b803f8b072",
	)
	request.Header.Set("X-Amz-Date", "20130524T000000Z")
	request.Header.Set("X-Amz-Storage-Class", "REDUCED_REDUNDANCY")
	request.Header.Set(
		"Authorization",
		"AWS4-HMAC-SHA256 "+
			"Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, "+
			"SignedHeaders=date;host;x-amz-content-sha256;x-amz-date;x-amz-storage-class, "+
			"Signature=98ad721746da40c64f1a55b78f14c238d841ea1380cd77a1b5971af0ece108bd",
	)

	result, err := newExampleVerifier(t).Verify(context.Background(), request)
	if err != nil {
		t.Fatalf("Verify() error = %v", err)
	}
	actual, err := io.ReadAll(result.Body)
	if err != nil {
		t.Fatalf("ReadAll() error = %v", err)
	}
	if !bytes.Equal(actual, payload) {
		t.Fatalf("body = %q, want %q", actual, payload)
	}
}

func TestOfficialPresignedGetVector(t *testing.T) {
	rawURL := "https://examplebucket.s3.amazonaws.com/test.txt?" +
		"X-Amz-Algorithm=AWS4-HMAC-SHA256&" +
		"X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20130524%2Fus-east-1%2Fs3%2Faws4_request&" +
		"X-Amz-Date=20130524T000000Z&" +
		"X-Amz-Expires=86400&" +
		"X-Amz-SignedHeaders=host&" +
		"X-Amz-Signature=aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404"
	request, err := http.NewRequestWithContext(
		context.Background(),
		http.MethodGet,
		rawURL,
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	result, err := newExampleVerifier(t).Verify(context.Background(), request)
	if err != nil {
		t.Fatalf("Verify() error = %v", err)
	}
	if result.AuthMode != AuthModeQuery || result.PayloadMode != PayloadModeUnsigned || result.Region != "us-east-1" {
		t.Fatalf("unexpected modes or region: %#v", result)
	}
	if !result.ExpiresAt.Equal(exampleTime.Add(24 * time.Hour)) {
		t.Fatalf("ExpiresAt = %v", result.ExpiresAt)
	}
}

func TestHeaderSigningTimeAcceptsSignedHTTPDateFallback(t *testing.T) {
	request := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://example.com/object", nil)
	expected := time.Date(2026, time.July, 25, 12, 34, 56, 0, time.UTC)
	request.Header.Set("Date", expected.Format(http.TimeFormat))

	actual, err := headerSigningTime(request, []string{"date", "host"})

	if err != nil {
		t.Fatalf("headerSigningTime() error = %v", err)
	}
	if !actual.Equal(expected) {
		t.Fatalf("headerSigningTime() = %s, want %s", actual, expected)
	}
}

func TestHeaderSigningTimeRequiresSelectedDateHeaderToBeSigned(t *testing.T) {
	request := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://example.com/object", nil)
	request.Header.Set("Date", time.Now().UTC().Format(http.TimeFormat))

	_, err := headerSigningTime(request, []string{"host"})

	assertErrorCode(t, err, ErrorMalformedSignedHeaders)
}

func TestStreamingPayloadRequiresSignedAWSChunkedContentEncoding(t *testing.T) {
	request := httptest.NewRequestWithContext(t.Context(), http.MethodPut, "https://example.com/object", nil)
	auth := &parsedAuth{
		mode:          AuthModeHeader,
		payload:       "STREAMING-AWS4-HMAC-SHA256-PAYLOAD",
		signedHeaders: []string{"host", "x-amz-decoded-content-length"},
	}
	request.Header.Set("X-Amz-Decoded-Content-Length", "0")

	_, err := newExampleVerifier(t).resultForRequest(t.Context(), request, auth, nil, "")
	assertErrorCode(t, err, ErrorUnsupportedPayloadMode)

	request.Header.Set("Content-Encoding", "gzip, aws-chunked")
	_, err = newExampleVerifier(t).resultForRequest(t.Context(), request, auth, nil, "")
	assertErrorCode(t, err, ErrorMalformedSignedHeaders)

	auth.signedHeaders = []string{"content-encoding", "host", "x-amz-decoded-content-length"}
	result, err := newExampleVerifier(t).resultForRequest(t.Context(), request, auth, nil, "")
	if err != nil {
		t.Fatalf("resultForRequest() error = %v", err)
	}
	if result.DecodedContentLength != 0 {
		t.Fatalf("DecodedContentLength = %d, want 0", result.DecodedContentLength)
	}
}

func TestPresignedBoundariesAndTampering(t *testing.T) {
	tests := []struct {
		name      string
		expires   string
		signedAt  time.Time
		now       time.Time
		mutate    func(*http.Request)
		errorCode ErrorCode
	}{
		{
			name:     "one second",
			expires:  "1",
			signedAt: exampleTime,
			now:      exampleTime.Add(time.Second - time.Nanosecond),
		},
		{
			name:     "maximum ttl",
			expires:  "604800",
			signedAt: exampleTime,
			now:      exampleTime.Add(7*24*time.Hour - time.Nanosecond),
		},
		{
			name:      "zero ttl",
			expires:   "0",
			signedAt:  exampleTime,
			now:       exampleTime,
			errorCode: ErrorMalformedQuery,
		},
		{
			name:      "ttl over maximum",
			expires:   "604801",
			signedAt:  exampleTime,
			now:       exampleTime,
			errorCode: ErrorMalformedQuery,
		},
		{
			name:      "expired",
			expires:   "1",
			signedAt:  exampleTime,
			now:       exampleTime.Add(time.Second),
			errorCode: ErrorPresignedExpired,
		},
		{
			name:      "future beyond skew",
			expires:   "60",
			signedAt:  exampleTime.Add(15*time.Minute + time.Second),
			now:       exampleTime,
			errorCode: ErrorPresignedNotYetValid,
		},
		{
			name:     "method tampered",
			expires:  "60",
			signedAt: exampleTime,
			now:      exampleTime,
			mutate: func(request *http.Request) {
				request.Method = http.MethodDelete
			},
			errorCode: ErrorSignatureMismatch,
		},
		{
			name:     "path tampered",
			expires:  "60",
			signedAt: exampleTime,
			now:      exampleTime,
			mutate: func(request *http.Request) {
				request.URL.Path += "-other"
			},
			errorCode: ErrorSignatureMismatch,
		},
		{
			name:     "query tampered",
			expires:  "60",
			signedAt: exampleTime,
			now:      exampleTime,
			mutate: func(request *http.Request) {
				request.URL.RawQuery += "&extra=value"
			},
			errorCode: ErrorSignatureMismatch,
		},
		{
			name:     "duplicate authentication query",
			expires:  "60",
			signedAt: exampleTime,
			now:      exampleTime,
			mutate: func(request *http.Request) {
				request.URL.RawQuery += "&X-Amz-Date=20130524T000000Z"
			},
			errorCode: ErrorMalformedQuery,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := presignedSDKRequest(t, http.MethodGet, test.expires, test.signedAt, nil)
			if test.mutate != nil {
				test.mutate(request)
			}
			verifier := verifierAt(t, test.now, Credential{
				AccessKeyID:     exampleAccessKey,
				SecretAccessKey: exampleSecretKey,
			})
			_, err := verifier.Verify(context.Background(), request)
			if test.errorCode == 0 {
				if err != nil {
					t.Fatalf("Verify() error = %v", err)
				}
				return
			}
			assertErrorCode(t, err, test.errorCode)
		})
	}
}

func TestPresignedPutDoesNotBindBody(t *testing.T) {
	request := presignedSDKRequest(
		t,
		http.MethodPut,
		"60",
		exampleTime,
		strings.NewReader("original"),
	)
	request.Body = io.NopCloser(strings.NewReader("replaced"))
	request.ContentLength = int64(len("replaced"))

	result, err := newExampleVerifier(t).Verify(context.Background(), request)
	if err != nil {
		t.Fatalf("Verify() error = %v", err)
	}
	actual, err := io.ReadAll(result.Body)
	if err != nil {
		t.Fatalf("ReadAll() error = %v", err)
	}
	if string(actual) != "replaced" {
		t.Fatalf("body = %q", actual)
	}
}

func TestAWSSDKV2SignerCompatibility(t *testing.T) {
	payload := []byte("cross implementation payload")
	request, err := http.NewRequestWithContext(
		context.Background(),
		http.MethodPut,
		"https://storage.example.test/bucket/a%2Fb//c?z=last&a=one&a=two",
		bytes.NewReader(payload),
	)
	if err != nil {
		t.Fatal(err)
	}
	payloadHash := sha256Hex(payload)
	request.Header.Set("X-Amz-Content-Sha256", payloadHash)
	request.Header.Add("X-Amz-Meta-Color", " blue   green ")
	signer := awsv4.NewSigner(func(options *awsv4.SignerOptions) {
		options.DisableURIPathEscaping = true
	})
	err = signer.SignHTTP(
		context.Background(),
		aws.Credentials{
			AccessKeyID:     exampleAccessKey,
			SecretAccessKey: exampleSecretKey,
		},
		request,
		payloadHash,
		"s3",
		"us-east-1",
		exampleTime,
	)
	if err != nil {
		t.Fatalf("SignHTTP() error = %v", err)
	}

	result, err := newExampleVerifier(t).Verify(context.Background(), request)
	if err != nil {
		t.Fatalf("Verify() error = %v", err)
	}
	actual, err := io.ReadAll(result.Body)
	if err != nil {
		t.Fatalf("ReadAll() error = %v", err)
	}
	if !bytes.Equal(actual, payload) {
		t.Fatalf("body = %q, want %q", actual, payload)
	}
}

func TestPayloadMismatchIsDeferredUntilEOF(t *testing.T) {
	request := signedSDKRequest(t, []byte("original"))
	request.Body = io.NopCloser(strings.NewReader("tampered"))
	request.ContentLength = int64(len("tampered"))

	result, err := newExampleVerifier(t).Verify(context.Background(), request)
	if err != nil {
		t.Fatalf("seed Verify() error = %v", err)
	}
	_, err = io.ReadAll(result.Body)
	assertErrorCode(t, err, ErrorPayloadHashMismatch)
}

func TestSessionToken(t *testing.T) {
	const token = "temporary-token"
	request := signedSDKRequestWithCredential(t, []byte("body"), aws.Credentials{
		AccessKeyID:     exampleAccessKey,
		SecretAccessKey: exampleSecretKey,
		SessionToken:    token,
	})
	verifier, err := New(staticProvider{credential: Credential{
		AccessKeyID:     exampleAccessKey,
		SecretAccessKey: exampleSecretKey,
		SessionToken:    token,
	}}, Options{
		Region:  "us-east-1",
		Service: "s3",
		Now:     func() time.Time { return exampleTime },
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = verifier.Verify(context.Background(), request); err != nil {
		t.Fatalf("Verify() error = %v", err)
	}
	request.Header.Set("X-Amz-Security-Token", "wrong")
	_, err = verifier.Verify(context.Background(), request)
	assertErrorCode(t, err, ErrorSessionTokenMismatch)
}

func TestAuthenticationAndTimeErrors(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*http.Request)
		code   ErrorCode
	}{
		{
			name: "missing",
			mutate: func(request *http.Request) {
				request.Header.Del("Authorization")
			},
			code: ErrorMissingAuthentication,
		},
		{
			name: "ambiguous",
			mutate: func(request *http.Request) {
				request.URL.RawQuery = "X-Amz-Algorithm=AWS4-HMAC-SHA256"
			},
			code: ErrorAmbiguousAuthentication,
		},
		{
			name: "malformed date",
			mutate: func(request *http.Request) {
				request.Header.Set("X-Amz-Date", "short")
			},
			code: ErrorMalformedDate,
		},
		{
			name: "unsorted headers",
			mutate: func(request *http.Request) {
				authorization := request.Header.Get("Authorization")
				start := strings.Index(authorization, "SignedHeaders=")
				end := strings.Index(authorization[start:], ",")
				request.Header.Set(
					"Authorization",
					authorization[:start]+
						"SignedHeaders=x-amz-date;host"+
						authorization[start+end:],
				)
			},
			code: ErrorMalformedSignedHeaders,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := signedSDKRequest(t, []byte("body"))
			test.mutate(request)
			_, err := newExampleVerifier(t).Verify(context.Background(), request)
			assertErrorCode(t, err, test.code)
		})
	}
}

func TestProviderErrorIsTypedWithoutLeakingAuthentication(t *testing.T) {
	request := signedSDKRequest(t, []byte("body"))
	internal := errors.New("database unavailable")
	verifier, err := New(staticProvider{err: internal}, Options{
		Region:  "us-east-1",
		Service: "s3",
		Now:     func() time.Time { return exampleTime },
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = verifier.Verify(context.Background(), request)
	assertErrorCode(t, err, ErrorCredentialProvider)
	if !errors.Is(err, internal) {
		t.Fatal("provider cause is not available through errors.Is")
	}
	if strings.Contains(err.Error(), request.Header.Get("Authorization")) {
		t.Fatal("error leaked authorization")
	}
}

func TestRawQueryKeepsPlusAndDuplicates(t *testing.T) {
	pairs, err := parseRawQuery("plus=+&plus=%2B&space=%20&empty")
	if err != nil {
		t.Fatal(err)
	}
	actual := canonicalQuery(pairs, false)
	want := "empty=&plus=%2B&plus=%2B&space=%20"
	if actual != want {
		t.Fatalf("canonical query = %q, want %q", actual, want)
	}
}

func signedSDKRequest(t *testing.T, payload []byte) *http.Request {
	t.Helper()
	return signedSDKRequestWithCredential(t, payload, aws.Credentials{
		AccessKeyID:     exampleAccessKey,
		SecretAccessKey: exampleSecretKey,
	})
}

func signedSDKRequestWithCredential(
	t *testing.T,
	payload []byte,
	credential aws.Credentials,
) *http.Request {
	t.Helper()
	request, err := http.NewRequestWithContext(
		context.Background(),
		http.MethodPut,
		"https://storage.example.test/bucket/object",
		bytes.NewReader(payload),
	)
	if err != nil {
		t.Fatal(err)
	}
	payloadHash := sha256Hex(payload)
	request.Header.Set("X-Amz-Content-Sha256", payloadHash)
	signer := awsv4.NewSigner(func(options *awsv4.SignerOptions) {
		options.DisableURIPathEscaping = true
	})
	if err = signer.SignHTTP(
		context.Background(),
		credential,
		request,
		payloadHash,
		"s3",
		"us-east-1",
		exampleTime,
	); err != nil {
		t.Fatal(err)
	}
	return request
}

func presignedSDKRequest(
	t *testing.T,
	method string,
	expires string,
	signedAt time.Time,
	body io.Reader,
) *http.Request {
	t.Helper()
	request, err := http.NewRequestWithContext(
		context.Background(),
		method,
		"https://storage.example.test/bucket/a%2Fb?initial=value",
		body,
	)
	if err != nil {
		t.Fatal(err)
	}
	query := request.URL.Query()
	query.Set("X-Amz-Expires", expires)
	request.URL.RawQuery = query.Encode()
	signer := awsv4.NewSigner(func(options *awsv4.SignerOptions) {
		options.DisableURIPathEscaping = true
	})
	signedURL, signedHeaders, err := signer.PresignHTTP(
		context.Background(),
		aws.Credentials{
			AccessKeyID:     exampleAccessKey,
			SecretAccessKey: exampleSecretKey,
		},
		request,
		"UNSIGNED-PAYLOAD",
		"s3",
		"us-east-1",
		signedAt,
	)
	if err != nil {
		t.Fatal(err)
	}
	signedRequest, err := http.NewRequestWithContext(
		context.Background(),
		method,
		signedURL,
		body,
	)
	if err != nil {
		t.Fatal(err)
	}
	signedRequest.Header = signedHeaders
	return signedRequest
}

func signedSDKRequestForRegion(t *testing.T, region string, payload []byte) *http.Request {
	t.Helper()
	request, err := http.NewRequestWithContext(
		context.Background(),
		http.MethodPut,
		"https://storage.example.test/bucket/object",
		bytes.NewReader(payload),
	)
	if err != nil {
		t.Fatal(err)
	}
	payloadHash := sha256Hex(payload)
	request.Header.Set("X-Amz-Content-Sha256", payloadHash)
	signer := awsv4.NewSigner(func(options *awsv4.SignerOptions) {
		options.DisableURIPathEscaping = true
	})
	if err = signer.SignHTTP(
		context.Background(),
		aws.Credentials{
			AccessKeyID:     exampleAccessKey,
			SecretAccessKey: exampleSecretKey,
		},
		request,
		payloadHash,
		"s3",
		region,
		exampleTime,
	); err != nil {
		t.Fatal(err)
	}
	return request
}

func presignedSDKRequestForRegion(t *testing.T, region string) *http.Request {
	t.Helper()
	request, err := http.NewRequestWithContext(
		context.Background(),
		http.MethodGet,
		"https://storage.example.test/bucket/object?X-Amz-Expires=60",
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	signer := awsv4.NewSigner(func(options *awsv4.SignerOptions) {
		options.DisableURIPathEscaping = true
	})
	signedURL, signedHeaders, err := signer.PresignHTTP(
		context.Background(),
		aws.Credentials{
			AccessKeyID:     exampleAccessKey,
			SecretAccessKey: exampleSecretKey,
		},
		request,
		"UNSIGNED-PAYLOAD",
		"s3",
		region,
		exampleTime,
	)
	if err != nil {
		t.Fatal(err)
	}
	signedRequest, err := http.NewRequestWithContext(
		context.Background(),
		http.MethodGet,
		signedURL,
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	signedRequest.Header = signedHeaders
	return signedRequest
}

func TestAllowAnyRegionOptionsValidation(t *testing.T) {
	provider := staticProvider{credential: Credential{
		AccessKeyID:     exampleAccessKey,
		SecretAccessKey: exampleSecretKey,
	}}
	if _, err := New(provider, Options{Service: "s3"}); !errors.Is(err, errScopeRequired) {
		t.Fatalf("empty region without AllowAnyRegion: err = %v, want %v", err, errScopeRequired)
	}
	if _, err := New(provider, Options{
		Region:         "us-east-1",
		AllowAnyRegion: true,
		Service:        "s3",
	}); !errors.Is(err, errScopeConflict) {
		t.Fatalf("region with AllowAnyRegion: err = %v, want %v", err, errScopeConflict)
	}
	if _, err := New(provider, Options{AllowAnyRegion: true}); !errors.Is(err, errScopeRequired) {
		t.Fatalf("missing service with AllowAnyRegion: err = %v, want %v", err, errScopeRequired)
	}
	if _, err := New(provider, Options{AllowAnyRegion: true, Service: "s3"}); err != nil {
		t.Fatalf("valid AllowAnyRegion New() error = %v", err)
	}
}

func TestAllowAnyRegionHeaderPresignedAndStreaming(t *testing.T) {
	provider := staticProvider{credential: Credential{
		AccessKeyID:     exampleAccessKey,
		SecretAccessKey: exampleSecretKey,
	}}
	anyVerifier, err := New(provider, Options{
		AllowAnyRegion: true,
		Service:        "s3",
		Now:            func() time.Time { return exampleTime },
	})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	// Header and presigned requests succeed for arbitrary valid regions.
	for _, region := range []string{"us-east-1", "cn", "auto", "ap-southeast-1", "custom_region_1"} {
		t.Run("header/"+region, func(t *testing.T) {
			payload := []byte("payload-for-" + region)
			req := signedSDKRequestForRegion(t, region, payload)
			res, verifyErr := anyVerifier.Verify(context.Background(), req)
			if verifyErr != nil {
				t.Fatalf("Verify() error = %v", verifyErr)
			}
			if res.Region != region {
				t.Fatalf("Region = %q, want %q", res.Region, region)
			}
			got, readErr := io.ReadAll(res.Body)
			if readErr != nil || !bytes.Equal(got, payload) {
				t.Fatalf("body = %q, err = %v", got, readErr)
			}
		})
		t.Run("presigned/"+region, func(t *testing.T) {
			req := presignedSDKRequestForRegion(t, region)
			res, verifyErr := anyVerifier.Verify(context.Background(), req)
			if verifyErr != nil {
				t.Fatalf("Verify() error = %v", verifyErr)
			}
			if res.Region != region || res.AuthMode != AuthModeQuery {
				t.Fatalf("unexpected result: %#v", res)
			}
		})
	}

	// Streaming signed payload binds chunk signatures to the request's region ("auto").
	t.Run("streaming/auto", func(t *testing.T) {
		const region = "auto"
		payload := []byte("hello streaming auto region")
		scopeDate := exampleTime.Format("20060102")
		timestamp := exampleTime.Format("20060102T150405Z")
		scope := scopeDate + "/" + region + "/s3/aws4_request"
		key := signingKey(exampleSecretKey, scopeDate, region, "s3")

		request, reqErr := http.NewRequestWithContext(
			context.Background(),
			http.MethodPut,
			"https://storage.example.test/bucket/stream.bin",
			nil,
		)
		if reqErr != nil {
			t.Fatal(reqErr)
		}
		request.Header.Set("Content-Encoding", "aws-chunked")
		request.Header.Set("X-Amz-Content-Sha256", "STREAMING-AWS4-HMAC-SHA256-PAYLOAD")
		request.Header.Set("X-Amz-Decoded-Content-Length", "27")
		signer := awsv4.NewSigner(func(options *awsv4.SignerOptions) {
			options.DisableURIPathEscaping = true
		})
		if signErr := signer.SignHTTP(
			context.Background(),
			aws.Credentials{AccessKeyID: exampleAccessKey, SecretAccessKey: exampleSecretKey},
			request,
			"STREAMING-AWS4-HMAC-SHA256-PAYLOAD",
			"s3",
			region,
			exampleTime,
		); signErr != nil {
			t.Fatal(signErr)
		}
		authHeader := request.Header.Get("Authorization")
		seedSig := authHeader[strings.LastIndex(authHeader, "Signature=")+len("Signature="):]

		chunk1STS := strings.Join([]string{
			"AWS4-HMAC-SHA256-PAYLOAD",
			timestamp,
			scope,
			seedSig,
			emptySHA256,
			sha256Hex(payload),
		}, "\n")
		chunk1Sig := hex.EncodeToString(signatureFor(key, chunk1STS))
		chunk0STS := strings.Join([]string{
			"AWS4-HMAC-SHA256-PAYLOAD",
			timestamp,
			scope,
			chunk1Sig,
			emptySHA256,
			emptySHA256,
		}, "\n")
		chunk0Sig := hex.EncodeToString(signatureFor(key, chunk0STS))

		var encoded bytes.Buffer
		encoded.WriteString("1b;chunk-signature=" + chunk1Sig + "\r\n")
		encoded.Write(payload)
		encoded.WriteString("\r\n0;chunk-signature=" + chunk0Sig + "\r\n\r\n")
		request.Body = io.NopCloser(&encoded)
		request.ContentLength = int64(encoded.Len())

		res, verifyErr := anyVerifier.Verify(context.Background(), request)
		if verifyErr != nil {
			t.Fatalf("Verify() error = %v", verifyErr)
		}
		if res.Region != region || res.PayloadMode != PayloadModeStreamingSigned {
			t.Fatalf("unexpected streaming result: %#v", res)
		}
		got, readErr := io.ReadAll(res.Body)
		if readErr != nil || !bytes.Equal(got, payload) {
			t.Fatalf("decoded = %q, err = %v", got, readErr)
		}
	})

	// Wrong secret key still fails signature verification under AllowAnyRegion.
	wrongSecretVerifier, err := New(staticProvider{credential: Credential{
		AccessKeyID:     exampleAccessKey,
		SecretAccessKey: "wrong-secret",
	}}, Options{
		AllowAnyRegion: true,
		Service:        "s3",
		Now:            func() time.Time { return exampleTime },
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = wrongSecretVerifier.Verify(context.Background(), signedSDKRequestForRegion(t, "auto", []byte("x")))
	assertErrorCode(t, err, ErrorSignatureMismatch)

	// Malformed regions are rejected as ErrorMalformedCredential.
	for _, badRegion := range []string{"", "bad space", "bad*char", strings.Repeat("a", maxRegionLength+1)} {
		req := signedSDKRequestForRegion(t, "auto", []byte("x"))
		auth := strings.Replace(req.Header.Get("Authorization"), "/auto/s3/", "/"+badRegion+"/s3/", 1)
		req.Header.Set("Authorization", auth)
		_, verifyErr := anyVerifier.Verify(context.Background(), req)
		assertErrorCode(t, verifyErr, ErrorMalformedCredential)
	}

	// Fixed-region verifier remains strictly backwards-compatible and rejects other regions.
	_, err = newExampleVerifier(t).Verify(context.Background(), signedSDKRequestForRegion(t, "auto", []byte("x")))
	assertErrorCode(t, err, ErrorMalformedCredential)
}

func verifierAt(t *testing.T, now time.Time, credential Credential) *Verifier {
	t.Helper()
	verifier, err := New(staticProvider{credential: credential}, Options{
		Region:        "us-east-1",
		Service:       "s3",
		MaxClockSkew:  15 * time.Minute,
		MaxPresignTTL: 7 * 24 * time.Hour,
		Now:           func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	return verifier
}

func assertErrorCode(t *testing.T, err error, expected ErrorCode) {
	t.Helper()
	var verifyErr *VerifyError
	if !errors.As(err, &verifyErr) {
		t.Fatalf("error = %v, want *VerifyError", err)
	}
	if verifyErr.Code != expected {
		t.Fatalf("error code = %q, want %q", verifyErr.Code, expected)
	}
}

func FuzzVerifierDoesNotPanic(f *testing.F) {
	f.Add("AWS4-HMAC-SHA256 bad", "bad=%", "/bucket/key")
	f.Add("", "", "/")
	f.Fuzz(func(f *testing.T, authorization, rawQuery, path string) {
		if len(authorization) > maxAuthorizationLength+1 ||
			len(rawQuery) > maxRawQueryLength+1 ||
			len(path) > 4096 {
			f.Skip()
		}
		parsedURL := &url.URL{
			Scheme:   "https",
			Host:     "example.test",
			Path:     path,
			RawQuery: rawQuery,
		}
		request := &http.Request{
			Method: http.MethodPut,
			URL:    parsedURL,
			Host:   parsedURL.Host,
			Header: make(http.Header),
			Body:   http.NoBody,
		}
		if authorization != "" {
			request.Header.Set("Authorization", authorization)
		}
		_, _ = newExampleVerifier(f).Verify(context.Background(), request)
		anyVerifier, err := New(staticProvider{credential: Credential{
			AccessKeyID:     exampleAccessKey,
			SecretAccessKey: exampleSecretKey,
		}}, Options{
			AllowAnyRegion: true,
			Service:        "s3",
			Now:            func() time.Time { return exampleTime },
		})
		if err == nil {
			_, _ = anyVerifier.Verify(context.Background(), request)
		}
	})
}
