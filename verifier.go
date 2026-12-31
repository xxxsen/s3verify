package s3verify

import (
	"context"
	"crypto/hmac"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const maxRegionLength = 64

type parsedAuth struct {
	mode           AuthMode
	accessKeyID    string
	scopeDate      string
	scopeRegion    string
	signedAt       time.Time
	expiresAt      time.Time
	signedHeaders  []string
	signature      string
	payload        string
	sessionToken   string
	canonicalQuery string
}

// Verifier validates S3 SigV4 seed signatures and request payloads.
type Verifier struct {
	provider CredentialProvider
	options  Options
}

var (
	errProviderRequired = errors.New("s3verify: credential provider is required")
	errScopeRequired    = errors.New("s3verify: region and service are required")
	errScopeConflict    = errors.New("s3verify: region and allow-any-region cannot both be set")
	errInvalidDuration  = errors.New("s3verify: invalid duration option")
)

// New constructs an isolated verifier.
func New(provider CredentialProvider, options Options) (*Verifier, error) {
	if provider == nil {
		return nil, errProviderRequired
	}
	if options.Service == "" {
		return nil, errScopeRequired
	}
	if options.AllowAnyRegion && options.Region != "" {
		return nil, errScopeConflict
	}
	if !options.AllowAnyRegion && options.Region == "" {
		return nil, errScopeRequired
	}
	if options.MaxClockSkew == 0 {
		options.MaxClockSkew = defaultMaxClockSkew
	}
	if options.MaxPresignTTL == 0 {
		options.MaxPresignTTL = defaultMaxPresignTTL
	}
	if options.MaxClockSkew < 0 || options.MaxPresignTTL < time.Second ||
		options.MaxPresignTTL > defaultMaxPresignTTL {
		return nil, errInvalidDuration
	}
	if options.Now == nil {
		options.Now = time.Now
	}
	return &Verifier{provider: provider, options: options}, nil
}

// Verify authenticates req before returning a body verifier. The caller must
// read Result.Body through successful EOF before publishing side effects.
func (v *Verifier) Verify(ctx context.Context, req *http.Request) (*Result, error) {
	if req == nil || req.URL == nil {
		return nil, verifyError(ErrorMalformedAuthorization)
	}
	pairs, err := parseRawQuery(req.URL.RawQuery)
	if err != nil {
		return nil, err
	}
	auth, err := v.parseAuthentication(req, pairs)
	if err != nil {
		return nil, err
	}
	if err := v.validateTime(auth); err != nil {
		return nil, err
	}

	credential, ok, err := v.provider.LookupCredential(ctx, auth.accessKeyID)
	if err != nil {
		return nil, verifyErrorCause(ErrorCredentialProvider, err)
	}
	if !ok || credential.AccessKeyID != auth.accessKeyID || credential.SecretAccessKey == "" {
		return nil, verifyError(ErrorUnknownCredential)
	}
	if !constantTimeStringEqual(credential.SessionToken, auth.sessionToken) {
		return nil, verifyError(ErrorSessionTokenMismatch)
	}

	uri, err := canonicalURI(req)
	if err != nil {
		return nil, err
	}
	headers, err := canonicalHeaders(req, auth.signedHeaders)
	if err != nil {
		return nil, err
	}
	canonicalRequest := strings.Join([]string{
		req.Method,
		uri,
		auth.canonicalQuery,
		headers,
		strings.Join(auth.signedHeaders, ";"),
		auth.payload,
	}, "\n")
	scope := strings.Join([]string{
		auth.scopeDate,
		auth.scopeRegion,
		v.options.Service,
		scopeTerminator,
	}, "/")
	timestamp := auth.signedAt.UTC().Format("20060102T150405Z")
	stringToSign := strings.Join([]string{
		signatureAlgorithm,
		timestamp,
		scope,
		sha256Hex([]byte(canonicalRequest)),
	}, "\n")
	key := signingKey(
		credential.SecretAccessKey,
		auth.scopeDate,
		auth.scopeRegion,
		v.options.Service,
	)
	expected := signatureFor(key, stringToSign)
	actual, decodeErr := hex.DecodeString(auth.signature)
	if decodeErr != nil || !hmac.Equal(expected, actual) {
		return nil, verifyError(ErrorSignatureMismatch)
	}

	return v.resultForRequest(ctx, req, auth, key, scope)
}

func (v *Verifier) parseAuthentication(req *http.Request, pairs []queryPair) (*parsedAuth, error) {
	authorization, hasHeader, err := uniqueHeader(
		req,
		"Authorization",
		ErrorMalformedAuthorization,
	)
	if err != nil {
		return nil, err
	}
	hasQuery := false
	for _, pair := range pairs {
		if isAuthenticationQueryKey(pair.key) {
			hasQuery = true
			break
		}
	}
	if hasHeader && hasQuery {
		return nil, verifyError(ErrorAmbiguousAuthentication)
	}
	if hasHeader {
		return v.parseHeaderAuthentication(req, authorization, pairs)
	}
	if hasQuery {
		return v.parseQueryAuthentication(pairs)
	}
	return nil, verifyError(ErrorMissingAuthentication)
}

func isAuthenticationQueryKey(key string) bool {
	switch key {
	case "X-Amz-Algorithm", "X-Amz-Credential", "X-Amz-Date",
		"X-Amz-Expires", "X-Amz-SignedHeaders", "X-Amz-Signature",
		"X-Amz-Security-Token":
		return true
	default:
		return false
	}
}

func (v *Verifier) parseHeaderAuthentication(
	req *http.Request,
	authorization string,
	pairs []queryPair,
) (*parsedAuth, error) {
	fields, err := parseHeaderFields(authorization)
	if err != nil {
		return nil, err
	}
	accessKey, scopeDate, scopeRegion, err := v.parseCredential(fields["Credential"])
	if err != nil {
		return nil, err
	}
	signedHeaders, err := parseSignedHeaders(fields["SignedHeaders"])
	if err != nil {
		return nil, err
	}
	if !isLowerHex64(fields["Signature"]) {
		return nil, verifyError(ErrorMalformedAuthorization)
	}

	signedAt, err := headerSigningTime(req, signedHeaders)
	if err != nil || signedAt.Format("20060102") != scopeDate {
		return nil, verifyError(ErrorMalformedDate)
	}

	payload, err := headerPayloadMode(req)
	if err != nil {
		return nil, err
	}
	token, _, err := uniqueHeader(
		req,
		"X-Amz-Security-Token",
		ErrorSessionTokenMismatch,
	)
	if err != nil {
		return nil, err
	}
	return &parsedAuth{
		mode:           AuthModeHeader,
		accessKeyID:    accessKey,
		scopeDate:      scopeDate,
		scopeRegion:    scopeRegion,
		signedAt:       signedAt,
		signedHeaders:  signedHeaders,
		signature:      fields["Signature"],
		payload:        payload,
		sessionToken:   token,
		canonicalQuery: canonicalQuery(pairs, false),
	}, nil
}

func parseHeaderFields(authorization string) (map[string]string, error) {
	if len(authorization) > maxAuthorizationLength {
		return nil, verifyError(ErrorMalformedAuthorization)
	}
	algorithm, fieldsText, found := strings.Cut(authorization, " ")
	if !found || algorithm == "" || fieldsText == "" {
		return nil, verifyError(ErrorMalformedAuthorization)
	}
	if algorithm != signatureAlgorithm {
		return nil, verifyError(ErrorUnsupportedAlgorithm)
	}
	fields := make(map[string]string, 3)
	for _, part := range strings.Split(fieldsText, ",") {
		key, value, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok || value == "" {
			return nil, verifyError(ErrorMalformedAuthorization)
		}
		switch key {
		case "Credential", "SignedHeaders", "Signature":
		default:
			return nil, verifyError(ErrorMalformedAuthorization)
		}
		if _, exists := fields[key]; exists {
			return nil, verifyError(ErrorMalformedAuthorization)
		}
		fields[key] = value
	}
	if len(fields) != 3 {
		return nil, verifyError(ErrorMalformedAuthorization)
	}
	return fields, nil
}

func headerSigningTime(req *http.Request, signedHeaders []string) (time.Time, error) {
	dateValue, hasAmzDate, err := uniqueHeader(req, "X-Amz-Date", ErrorMalformedDate)
	if err != nil {
		return time.Time{}, err
	}
	if hasAmzDate {
		if !containsSorted(signedHeaders, "x-amz-date") {
			return time.Time{}, verifyError(ErrorMalformedSignedHeaders)
		}
		return parseBasicTime(dateValue)
	}

	dateValue, _, err = uniqueHeader(req, "Date", ErrorMalformedDate)
	if err != nil || dateValue == "" {
		return time.Time{}, verifyError(ErrorMalformedDate)
	}
	if !containsSorted(signedHeaders, "date") {
		return time.Time{}, verifyError(ErrorMalformedSignedHeaders)
	}
	parsed, err := http.ParseTime(dateValue)
	if err != nil {
		return time.Time{}, verifyError(ErrorMalformedDate)
	}
	return parsed.UTC(), nil
}

func headerPayloadMode(req *http.Request) (string, error) {
	payload, exists, err := uniqueHeader(
		req,
		"X-Amz-Content-Sha256",
		ErrorUnsupportedPayloadMode,
	)
	if err != nil || !exists {
		return "", verifyError(ErrorUnsupportedPayloadMode)
	}
	if _, err := parsePayloadMode(payload); err != nil {
		return "", err
	}
	return payload, nil
}

func (v *Verifier) parseQueryAuthentication(
	pairs []queryPair,
) (*parsedAuth, error) {
	values, err := authenticationQueryValues(pairs)
	if err != nil {
		return nil, err
	}
	if values["X-Amz-Algorithm"] != signatureAlgorithm {
		return nil, verifyError(ErrorUnsupportedAlgorithm)
	}
	accessKey, scopeDate, scopeRegion, err := v.parseCredential(values["X-Amz-Credential"])
	if err != nil {
		return nil, err
	}
	signedHeaders, err := parseSignedHeaders(values["X-Amz-SignedHeaders"])
	if err != nil {
		return nil, err
	}
	if !isLowerHex64(values["X-Amz-Signature"]) {
		return nil, verifyError(ErrorMalformedQuery)
	}
	signedAt, err := parseBasicTime(values["X-Amz-Date"])
	if err != nil || signedAt.Format("20060102") != scopeDate {
		return nil, verifyError(ErrorMalformedDate)
	}
	expiresSeconds, err := parsePositiveDecimal(values["X-Amz-Expires"])
	if err != nil || expiresSeconds > int64(v.options.MaxPresignTTL/time.Second) {
		return nil, verifyError(ErrorMalformedQuery)
	}
	token := values["X-Amz-Security-Token"]
	return &parsedAuth{
		mode:           AuthModeQuery,
		accessKeyID:    accessKey,
		scopeDate:      scopeDate,
		scopeRegion:    scopeRegion,
		signedAt:       signedAt,
		expiresAt:      signedAt.Add(time.Duration(expiresSeconds) * time.Second),
		signedHeaders:  signedHeaders,
		signature:      values["X-Amz-Signature"],
		payload:        "UNSIGNED-PAYLOAD",
		sessionToken:   token,
		canonicalQuery: canonicalQuery(pairs, true),
	}, nil
}

func authenticationQueryValues(pairs []queryPair) (map[string]string, error) {
	values := make(map[string]string, 7)
	for _, pair := range pairs {
		if !isAuthenticationQueryKey(pair.key) {
			continue
		}
		if _, exists := values[pair.key]; exists {
			return nil, verifyError(ErrorMalformedQuery)
		}
		values[pair.key] = pair.value
	}
	required := []string{
		"X-Amz-Algorithm",
		"X-Amz-Credential",
		"X-Amz-Date",
		"X-Amz-Expires",
		"X-Amz-SignedHeaders",
		"X-Amz-Signature",
	}
	for _, name := range required {
		if values[name] == "" {
			return nil, verifyError(ErrorMalformedQuery)
		}
	}
	if token, exists := values["X-Amz-Security-Token"]; exists && token == "" {
		return nil, verifyError(ErrorMalformedQuery)
	}
	return values, nil
}

func (v *Verifier) parseCredential(value string) (string, string, string, error) {
	parts := strings.Split(value, "/")
	if len(parts) != 5 || parts[0] == "" || len(parts[0]) > 256 ||
		len(parts[1]) != 8 || !v.validCredentialRegion(parts[2]) ||
		parts[3] != v.options.Service || parts[4] != scopeTerminator {
		return "", "", "", verifyError(ErrorMalformedCredential)
	}
	if _, err := time.Parse("20060102", parts[1]); err != nil {
		return "", "", "", verifyError(ErrorMalformedCredential)
	}
	return parts[0], parts[1], parts[2], nil
}

func (v *Verifier) validCredentialRegion(region string) bool {
	if !v.options.AllowAnyRegion {
		return region == v.options.Region
	}
	return isValidRegion(region)
}

func isValidRegion(region string) bool {
	if region == "" || len(region) > maxRegionLength {
		return false
	}
	for index := range len(region) {
		ch := region[index]
		isLetter := (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z')
		isDigit := ch >= '0' && ch <= '9'
		if !isLetter && !isDigit && ch != '-' && ch != '_' {
			return false
		}
	}
	return true
}

func parseBasicTime(value string) (time.Time, error) {
	if len(value) != len("20060102T150405Z") {
		return time.Time{}, verifyError(ErrorMalformedDate)
	}
	parsed, err := time.Parse("20060102T150405Z", value)
	if err != nil {
		return time.Time{}, verifyError(ErrorMalformedDate)
	}
	return parsed.UTC(), nil
}

func parsePositiveDecimal(value string) (int64, error) {
	if value == "" {
		return 0, verifyError(ErrorMalformedQuery)
	}
	for i := range len(value) {
		if value[i] < '0' || value[i] > '9' {
			return 0, verifyError(ErrorMalformedQuery)
		}
	}
	parsed, err := strconv.ParseInt(value, 10, 64)
	if err != nil || parsed < 1 {
		return 0, verifyError(ErrorMalformedQuery)
	}
	return parsed, nil
}

func (v *Verifier) validateTime(auth *parsedAuth) error {
	now := v.options.Now().UTC()
	if auth.mode == AuthModeQuery {
		if auth.signedAt.After(now.Add(v.options.MaxClockSkew)) {
			return verifyError(ErrorPresignedNotYetValid)
		}
		if !now.Before(auth.expiresAt) {
			return verifyError(ErrorPresignedExpired)
		}
		return nil
	}
	difference := now.Sub(auth.signedAt)
	if difference < -v.options.MaxClockSkew || difference > v.options.MaxClockSkew {
		return verifyError(ErrorRequestTimeSkewed)
	}
	return nil
}

func parsePayloadMode(value string) (PayloadMode, error) {
	switch value {
	case "UNSIGNED-PAYLOAD":
		return PayloadModeUnsigned, nil
	case "STREAMING-AWS4-HMAC-SHA256-PAYLOAD":
		return PayloadModeStreamingSigned, nil
	case "STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER":
		return PayloadModeStreamingSignedTrailer, nil
	case "STREAMING-UNSIGNED-PAYLOAD-TRAILER":
		return PayloadModeStreamingUnsignedTrailer, nil
	default:
		if isLowerHex64(value) {
			return PayloadModeSigned, nil
		}
		return "", verifyError(ErrorUnsupportedPayloadMode)
	}
}

func (v *Verifier) resultForRequest(
	ctx context.Context,
	req *http.Request,
	auth *parsedAuth,
	key []byte,
	scope string,
) (*Result, error) {
	mode, err := parsePayloadMode(auth.payload)
	if err != nil {
		return nil, err
	}
	body := req.Body
	if body == nil {
		body = http.NoBody
	}
	result := &Result{
		AccessKeyID:          auth.accessKeyID,
		Region:               auth.scopeRegion,
		AuthMode:             auth.mode,
		PayloadMode:          mode,
		SignedAt:             auth.signedAt,
		ExpiresAt:            auth.expiresAt,
		DecodedContentLength: req.ContentLength,
		Trailers:             make(http.Header),
	}
	switch mode {
	case PayloadModeSigned:
		result.Body = newHashReadCloser(ctx, body, auth.payload)
	case PayloadModeUnsigned:
		result.Body = newContextReadCloser(ctx, body)
	case PayloadModeStreamingSigned, PayloadModeStreamingSignedTrailer,
		PayloadModeStreamingUnsignedTrailer:
		if auth.mode != AuthModeHeader {
			return nil, verifyError(ErrorUnsupportedPayloadMode)
		}
		if err := validateStreamingContentEncoding(req, auth.signedHeaders); err != nil {
			return nil, err
		}
		decodedLength, err := decodedContentLength(req)
		if err != nil {
			return nil, err
		}
		trailerNames, err := declaredTrailers(req, auth.signedHeaders, mode)
		if err != nil {
			return nil, err
		}
		result.DecodedContentLength = decodedLength
		result.Body = newStreamingReadCloser(streamingOptions{
			context:       ctx,
			body:          body,
			mode:          mode,
			decodedLength: decodedLength,
			timestamp:     auth.signedAt.Format("20060102T150405Z"),
			scope:         scope,
			signingKey:    key,
			seedSignature: auth.signature,
			trailerNames:  trailerNames,
			trailers:      result.Trailers,
		})
	}
	return result, nil
}

func validateStreamingContentEncoding(req *http.Request, signedHeaders []string) error {
	value, exists, err := uniqueHeader(
		req,
		"Content-Encoding",
		ErrorUnsupportedPayloadMode,
	)
	if err != nil || !exists || !containsHeaderToken(value, "aws-chunked") {
		return verifyError(ErrorUnsupportedPayloadMode)
	}
	if !containsSorted(signedHeaders, "content-encoding") {
		return verifyError(ErrorMalformedSignedHeaders)
	}
	return nil
}

func containsHeaderToken(value, wanted string) bool {
	for _, token := range strings.Split(value, ",") {
		if strings.EqualFold(strings.TrimSpace(token), wanted) {
			return true
		}
	}
	return false
}

func decodedContentLength(req *http.Request) (int64, error) {
	value, ok, err := uniqueHeader(
		req,
		"X-Amz-Decoded-Content-Length",
		ErrorDecodedLengthMismatch,
	)
	if err != nil || !ok || value == "" {
		return 0, verifyError(ErrorDecodedLengthMismatch)
	}
	for i := range len(value) {
		if value[i] < '0' || value[i] > '9' {
			return 0, verifyError(ErrorDecodedLengthMismatch)
		}
	}
	length, err := strconv.ParseInt(value, 10, 64)
	if err != nil || length < 0 {
		return 0, verifyError(ErrorDecodedLengthMismatch)
	}
	return length, nil
}

func declaredTrailers(
	req *http.Request,
	signedHeaders []string,
	mode PayloadMode,
) ([]string, error) {
	if mode != PayloadModeStreamingSignedTrailer &&
		mode != PayloadModeStreamingUnsignedTrailer {
		if _, exists, _ := uniqueHeader(req, "X-Amz-Trailer", ErrorMalformedTrailer); exists {
			return nil, verifyError(ErrorMalformedTrailer)
		}
		return nil, nil
	}
	if !containsSorted(signedHeaders, "x-amz-trailer") {
		return nil, verifyError(ErrorMalformedSignedHeaders)
	}
	value, ok, err := uniqueHeader(req, "X-Amz-Trailer", ErrorMalformedTrailer)
	if err != nil || !ok || value == "" {
		return nil, verifyError(ErrorMalformedTrailer)
	}
	parts := strings.Split(value, ",")
	if len(parts) > maxSignedHeaders {
		return nil, verifyError(ErrorMalformedTrailer)
	}
	names := make([]string, 0, len(parts))
	for _, part := range parts {
		name := strings.TrimSpace(part)
		if !isLowerHeaderName(name) || name == "x-amz-trailer-signature" {
			return nil, verifyError(ErrorMalformedTrailer)
		}
		names = append(names, name)
	}
	for i := 1; i < len(names); i++ {
		if names[i-1] >= names[i] {
			return nil, verifyError(ErrorMalformedTrailer)
		}
	}
	return names, nil
}

func constantTimeStringEqual(left, right string) bool {
	if len(left) != len(right) {
		dummy := make([]byte, len(left))
		_ = hmac.Equal([]byte(left), dummy)
		return false
	}
	return hmac.Equal([]byte(left), []byte(right))
}

var _ io.ReadCloser = http.NoBody
