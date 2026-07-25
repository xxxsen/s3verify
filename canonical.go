package s3verify

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"sort"
	"strconv"
	"strings"
)

const (
	signatureAlgorithm = "AWS4-HMAC-SHA256"
	scopeTerminator    = "aws4_request"
	emptySHA256        = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

	maxAuthorizationLength = 8 << 10
	maxRawQueryLength      = 64 << 10
	maxSignedHeaders       = 64
	maxHeaderValueLength   = 16 << 10
)

type queryPair struct {
	key   string
	value string
}

func sha256Hex(value []byte) string {
	sum := sha256.Sum256(value)
	return hex.EncodeToString(sum[:])
}

func hmacSHA256(key []byte, value string) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(value))
	return mac.Sum(nil)
}

func signingKey(secret, date, region, service string) []byte {
	key := hmacSHA256([]byte("AWS4"+secret), date)
	key = hmacSHA256(key, region)
	key = hmacSHA256(key, service)
	return hmacSHA256(key, scopeTerminator)
}

func signatureFor(key []byte, stringToSign string) []byte {
	return hmacSHA256(key, stringToSign)
}

func isLowerHex64(value string) bool {
	if len(value) != 64 {
		return false
	}
	for i := range len(value) {
		if !isLowerHexCharacter(value[i]) {
			return false
		}
	}
	return true
}

func isLowerHexCharacter(value byte) bool {
	return value >= '0' && value <= '9' || value >= 'a' && value <= 'f'
}

func awsEncode(value string, encodeSlash bool) string {
	var builder strings.Builder
	builder.Grow(len(value))
	for i := 0; i < len(value); i++ {
		ch := value[i]
		if isUnreserved(ch) || (!encodeSlash && ch == '/') {
			builder.WriteByte(ch)
			continue
		}
		builder.WriteByte('%')
		builder.WriteByte("0123456789ABCDEF"[ch>>4])
		builder.WriteByte("0123456789ABCDEF"[ch&15])
	}
	return builder.String()
}

func isUnreserved(ch byte) bool {
	return ch >= 'a' && ch <= 'z' ||
		ch >= 'A' && ch <= 'Z' ||
		ch >= '0' && ch <= '9' ||
		ch == '-' || ch == '_' || ch == '.' || ch == '~'
}

func canonicalURI(req *http.Request) (string, error) {
	escaped := req.URL.EscapedPath()
	if escaped == "" {
		escaped = "/"
	}
	if escaped[0] != '/' {
		return "", verifyError(ErrorMalformedAuthorization)
	}

	var builder strings.Builder
	builder.Grow(len(escaped))
	for i := 0; i < len(escaped); i++ {
		ch := escaped[i]
		switch {
		case ch == '/':
			builder.WriteByte(ch)
		case ch == '%':
			if i+2 >= len(escaped) || fromHex(escaped[i+1]) < 0 || fromHex(escaped[i+2]) < 0 {
				return "", verifyError(ErrorMalformedAuthorization)
			}
			builder.WriteByte('%')
			builder.WriteByte("0123456789ABCDEF"[fromHex(escaped[i+1])])
			builder.WriteByte("0123456789ABCDEF"[fromHex(escaped[i+2])])
			i += 2
		case isUnreserved(ch):
			builder.WriteByte(ch)
		default:
			builder.WriteByte('%')
			builder.WriteByte("0123456789ABCDEF"[ch>>4])
			builder.WriteByte("0123456789ABCDEF"[ch&15])
		}
	}
	return builder.String(), nil
}

func fromHex(ch byte) int {
	switch {
	case ch >= '0' && ch <= '9':
		return int(ch - '0')
	case ch >= 'a' && ch <= 'f':
		return int(ch-'a') + 10
	case ch >= 'A' && ch <= 'F':
		return int(ch-'A') + 10
	default:
		return -1
	}
}

func parseRawQuery(raw string) ([]queryPair, error) {
	if len(raw) > maxRawQueryLength {
		return nil, verifyError(ErrorMalformedQuery)
	}
	if raw == "" {
		return nil, nil
	}
	parts := strings.Split(raw, "&")
	pairs := make([]queryPair, 0, len(parts))
	for _, part := range parts {
		key, value, _ := strings.Cut(part, "=")
		decodedKey, ok := strictPercentDecode(key)
		if !ok {
			return nil, verifyError(ErrorMalformedQuery)
		}
		decodedValue, ok := strictPercentDecode(value)
		if !ok {
			return nil, verifyError(ErrorMalformedQuery)
		}
		pairs = append(pairs, queryPair{key: decodedKey, value: decodedValue})
	}
	return pairs, nil
}

func strictPercentDecode(value string) (string, bool) {
	if !strings.Contains(value, "%") {
		return value, true
	}
	decoded := make([]byte, 0, len(value))
	for i := 0; i < len(value); i++ {
		if value[i] != '%' {
			decoded = append(decoded, value[i])
			continue
		}
		if i+2 >= len(value) {
			return "", false
		}
		high, low := fromHex(value[i+1]), fromHex(value[i+2])
		if high < 0 || low < 0 {
			return "", false
		}
		var decodedByte [1]byte
		if _, err := hex.Decode(decodedByte[:], []byte(value[i+1:i+3])); err != nil {
			return "", false
		}
		decoded = append(decoded, decodedByte[0])
		i += 2
	}
	return string(decoded), true
}

func canonicalQuery(pairs []queryPair, excludeSignature bool) string {
	encoded := make([]queryPair, 0, len(pairs))
	for _, pair := range pairs {
		if excludeSignature && pair.key == "X-Amz-Signature" {
			continue
		}
		encoded = append(encoded, queryPair{
			key:   awsEncode(pair.key, true),
			value: awsEncode(pair.value, true),
		})
	}
	sort.Slice(encoded, func(i, j int) bool {
		if encoded[i].key == encoded[j].key {
			return encoded[i].value < encoded[j].value
		}
		return encoded[i].key < encoded[j].key
	})
	var builder strings.Builder
	for i, pair := range encoded {
		if i > 0 {
			builder.WriteByte('&')
		}
		builder.WriteString(pair.key)
		builder.WriteByte('=')
		builder.WriteString(pair.value)
	}
	return builder.String()
}

func parseSignedHeaders(value string) ([]string, error) {
	if value == "" {
		return nil, verifyError(ErrorMalformedSignedHeaders)
	}
	headers := strings.Split(value, ";")
	if len(headers) > maxSignedHeaders {
		return nil, verifyError(ErrorMalformedSignedHeaders)
	}
	for i, name := range headers {
		if name == "" || !isLowerHeaderName(name) {
			return nil, verifyError(ErrorMalformedSignedHeaders)
		}
		if i > 0 && headers[i-1] >= name {
			return nil, verifyError(ErrorMalformedSignedHeaders)
		}
	}
	if !containsSorted(headers, "host") {
		return nil, verifyError(ErrorMalformedSignedHeaders)
	}
	return headers, nil
}

func isLowerHeaderName(value string) bool {
	for i := range len(value) {
		ch := value[i]
		if ch >= 'A' && ch <= 'Z' {
			return false
		}
		if !isLowerHeaderNameCharacter(ch) {
			return false
		}
	}
	return true
}

func isLowerHeaderNameCharacter(ch byte) bool {
	return ch >= 'a' && ch <= 'z' ||
		ch >= '0' && ch <= '9' ||
		strings.ContainsRune("!#$%&'*+-.^_`|~", rune(ch))
}

func containsSorted(values []string, wanted string) bool {
	index := sort.SearchStrings(values, wanted)
	return index < len(values) && values[index] == wanted
}

func canonicalHeaders(req *http.Request, signed []string) (string, error) {
	if err := requireSignedRequestHeaders(req, signed); err != nil {
		return "", err
	}

	var builder strings.Builder
	for _, name := range signed {
		values, err := requestHeaderValues(req, name)
		if err != nil {
			return "", err
		}
		normalized := make([]string, 0, len(values))
		for _, value := range values {
			canonical, ok := normalizeHeaderValue(value)
			if !ok || len(canonical) > maxHeaderValueLength {
				return "", verifyError(ErrorMalformedSignedHeaders)
			}
			normalized = append(normalized, canonical)
		}
		builder.WriteString(name)
		builder.WriteByte(':')
		builder.WriteString(strings.Join(normalized, ","))
		builder.WriteByte('\n')
	}
	return builder.String(), nil
}

func requireSignedRequestHeaders(req *http.Request, signed []string) error {
	for key := range req.Header {
		name := strings.ToLower(key)
		if name == "authorization" || name == "x-amz-content-sha256" {
			continue
		}
		if name == "content-md5" || strings.HasPrefix(name, "x-amz-") {
			if !containsSorted(signed, name) {
				return verifyError(ErrorMalformedSignedHeaders)
			}
		}
	}
	return nil
}

func requestHeaderValues(req *http.Request, name string) ([]string, error) {
	switch name {
	case "host":
		if req.Host == "" {
			return nil, verifyError(ErrorMalformedSignedHeaders)
		}
		return []string{req.Host}, nil
	case "content-length":
		if req.ContentLength < 0 {
			return nil, verifyError(ErrorMalformedSignedHeaders)
		}
		return []string{strconv.FormatInt(req.ContentLength, 10)}, nil
	}

	var values []string
	matchingKeys := 0
	for key, current := range req.Header {
		if strings.EqualFold(key, name) {
			matchingKeys++
			values = append(values, current...)
		}
	}
	if matchingKeys != 1 || len(values) == 0 {
		return nil, verifyError(ErrorMalformedSignedHeaders)
	}
	return values, nil
}

func uniqueHeader(req *http.Request, name string, code ErrorCode) (string, bool, error) {
	var values []string
	matchingKeys := 0
	for key, current := range req.Header {
		if strings.EqualFold(key, name) {
			matchingKeys++
			values = append(values, current...)
		}
	}
	if matchingKeys == 0 {
		return "", false, nil
	}
	if matchingKeys != 1 || len(values) != 1 {
		return "", true, verifyError(code)
	}
	return values[0], true, nil
}

func normalizeHeaderValue(value string) (string, bool) {
	var builder strings.Builder
	builder.Grow(len(value))
	pendingSpace := false
	wrote := false
	for i := 0; i < len(value); i++ {
		ch := value[i]
		if ch == ' ' || ch == '\t' {
			if wrote {
				pendingSpace = true
			}
			continue
		}
		if ch < 0x20 || ch == 0x7f {
			return "", false
		}
		if pendingSpace {
			builder.WriteByte(' ')
			pendingSpace = false
		}
		builder.WriteByte(ch)
		wrote = true
	}
	return builder.String(), true
}
