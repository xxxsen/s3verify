package s3verify

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"time"
)

const (
	defaultMaxClockSkew  = 15 * time.Minute
	defaultMaxPresignTTL = 7 * 24 * time.Hour
)

// AuthMode identifies where the SigV4 authentication data was supplied.
type AuthMode string

const (
	AuthModeHeader AuthMode = "header"
	AuthModeQuery  AuthMode = "query"
)

// PayloadMode identifies how request body integrity is verified.
type PayloadMode string

const (
	PayloadModeSigned                   PayloadMode = "signed"
	PayloadModeUnsigned                 PayloadMode = "unsigned"
	PayloadModeStreamingSigned          PayloadMode = "streaming-signed"
	PayloadModeStreamingSignedTrailer   PayloadMode = "streaming-signed-trailer"
	PayloadModeStreamingUnsignedTrailer PayloadMode = "streaming-unsigned-trailer"
)

// Credential contains the material used to verify one access key. SessionToken
// is empty for long-lived credentials.
type Credential struct {
	AccessKeyID     string
	SecretAccessKey string
	SessionToken    string
}

// CredentialProvider resolves credentials for each request. Verifier does not
// cache returned credentials or derived signing keys.
type CredentialProvider interface {
	LookupCredential(ctx context.Context, accessKeyID string) (Credential, bool, error)
}

// CredentialProviderFunc adapts a function to CredentialProvider.
type CredentialProviderFunc func(context.Context, string) (Credential, bool, error)

// LookupCredential implements CredentialProvider.
func (f CredentialProviderFunc) LookupCredential(
	ctx context.Context,
	accessKeyID string,
) (Credential, bool, error) {
	return f(ctx, accessKeyID)
}

// Options configures a Verifier. Exactly one of Region or AllowAnyRegion must
// be configured. When AllowAnyRegion is true, any syntactically valid credential
// scope region (1-64 ASCII letters, digits, '-' or '_') is accepted and used to
// derive the SigV4 signing key and scope.
type Options struct {
	Region         string
	AllowAnyRegion bool
	Service        string
	MaxClockSkew   time.Duration
	MaxPresignTTL  time.Duration
	Now            func() time.Time
}

// Result describes verified authentication and supplies the only body reader
// the caller may consume. Body verification is complete only after a successful
// EOF. Trailers are populated only after the streaming trailer was verified.
type Result struct {
	AccessKeyID          string
	Region               string
	AuthMode             AuthMode
	PayloadMode          PayloadMode
	SignedAt             time.Time
	ExpiresAt            time.Time
	DecodedContentLength int64
	Body                 io.ReadCloser
	Trailers             http.Header
}

// ErrorCode is a stable, low-cardinality verifier failure category.
type ErrorCode uint8

const (
	ErrorMissingAuthentication ErrorCode = iota + 1
	ErrorAmbiguousAuthentication
	ErrorMalformedAuthorization
	ErrorMalformedQuery
	ErrorMalformedCredential
	ErrorMalformedDate
	ErrorMalformedSignedHeaders
	ErrorUnsupportedAlgorithm
	ErrorUnsupportedPayloadMode
	ErrorUnknownCredential
	ErrorSessionTokenMismatch
	ErrorSignatureMismatch
	ErrorRequestTimeSkewed
	ErrorPresignedNotYetValid
	ErrorPresignedExpired
	ErrorPayloadHashMismatch
	ErrorMalformedChunk
	ErrorChunkSignatureMismatch
	ErrorDecodedLengthMismatch
	ErrorMalformedTrailer
	ErrorTrailerSignatureMismatch
	ErrorCredentialProvider
)

var errorCodeNames = [...]string{
	"unknown",
	"missing_authentication",
	"ambiguous_authentication",
	"malformed_authorization",
	"malformed_query",
	"malformed_credential",
	"malformed_date",
	"malformed_signed_headers",
	"unsupported_algorithm",
	"unsupported_payload_mode",
	"unknown_credential",
	"session_token_mismatch",
	"signature_mismatch",
	"request_time_skewed",
	"presigned_not_yet_valid",
	"presigned_expired",
	"payload_hash_mismatch",
	"malformed_chunk",
	"chunk_signature_mismatch",
	"decoded_length_mismatch",
	"malformed_trailer",
	"trailer_signature_mismatch",
	"credential_provider",
}

// String returns the stable external name of a code.
func (c ErrorCode) String() string {
	index := int(c)
	if index < 1 || index >= len(errorCodeNames) {
		return errorCodeNames[0]
	}
	return errorCodeNames[index]
}

// VerifyError is safe to expose as a category and message. Error never embeds
// credentials, signatures, authorization headers, tokens, or request URLs.
type VerifyError struct {
	Code  ErrorCode
	Cause error
}

// Error implements error.
func (e *VerifyError) Error() string {
	if e == nil {
		return "<nil>"
	}
	return fmt.Sprintf("s3verify: %s", e.Code.String())
}

// Unwrap exposes only internal provider/transport causes to trusted logging.
func (e *VerifyError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Cause
}

func verifyError(code ErrorCode) error {
	return &VerifyError{Code: code}
}

func verifyErrorCause(code ErrorCode, cause error) error {
	return &VerifyError{Code: code, Cause: cause}
}
