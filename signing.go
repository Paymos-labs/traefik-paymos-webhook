package traefik_paymos_webhook

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/url"
	"sort"
	"strconv"
	"strings"
)

const (
	// CanonicalAPIBaseURL is the single shared Paymos Merchant API host used for
	// both Production (pk_live_* / rk_live_*) and Sandbox (pk_test_* / rk_test_*).
	// See https://paymos.io/docs/overview and https://paymos.io/docs/testing.
	CanonicalAPIBaseURL = "https://api.paymos.io"

	// RequestTimestampHeader is the canonical Paymos HMAC request timestamp header.
	RequestTimestampHeader = "X-Request-Timestamp"
)

// SignedRequestHeaders holds canonical Paymos Merchant API authentication headers.
type SignedRequestHeaders struct {
	Authorization    string
	RequestTimestamp string
	Signature        string
	CanonicalString  string
	BodySHA256       string
}

// CanonicalQuery encodes query parameters according to the Paymos HMAC contract:
// RFC 3986 percent-encoding, sorted keys, sorted repeated values, and a leading
// "?" when non-empty.
func CanonicalQuery(params url.Values) string {
	if len(params) == 0 {
		return ""
	}
	keys := make([]string, 0, len(params))
	for k := range params {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var b strings.Builder
	first := true
	for _, k := range keys {
		vals := append([]string(nil), params[k]...)
		sort.Strings(vals)
		encKey := rfc3986Escape(k)
		for _, v := range vals {
			if first {
				b.WriteByte('?')
				first = false
			} else {
				b.WriteByte('&')
			}
			b.WriteString(encKey)
			b.WriteByte('=')
			b.WriteString(rfc3986Escape(v))
		}
	}
	return b.String()
}

// SignRequest computes canonical Paymos Merchant API HMAC-SHA256 authentication
// headers:
//
//   - Authorization: HMAC-SHA256 {api_key}:{base64_hmac_sha256}
//   - X-Request-Timestamp: {unix_seconds}
//
// Canonical string format:
//
//	{timestamp}\n{UPPERCASE_METHOD}\n{path}\n{query_with_optional_leading_question_mark}\n{body_hash}
//
// When body is empty, body_hash is the empty string "" (never sha256("")).
func SignRequest(apiKey, apiSecret, method, path, canonicalQuery string, body []byte, timestampUnix int64) (SignedRequestHeaders, error) {
	if apiKey == "" || strings.TrimSpace(apiKey) != apiKey || strings.ContainsAny(apiKey, ":\r\n\t ") {
		return SignedRequestHeaders{}, errors.New("api key must be non-empty without whitespace, control characters, or colons")
	}
	for i := 0; i < len(apiKey); i++ {
		if apiKey[i] < 0x20 || apiKey[i] >= 0x7f {
			return SignedRequestHeaders{}, errors.New("api key must contain printable ASCII characters only")
		}
	}
	if strings.HasPrefix(strings.ToLower(apiKey), "wgt_") {
		return SignedRequestHeaders{}, errors.New("widget tokens (wgt_*) cannot be used for HMAC API authentication")
	}
	if apiSecret == "" || strings.TrimSpace(apiSecret) != apiSecret || strings.ContainsAny(apiSecret, "\r\n") {
		return SignedRequestHeaders{}, errors.New("api secret must be non-empty without leading/trailing whitespace or line breaks")
	}
	if timestampUnix <= 0 {
		return SignedRequestHeaders{}, errors.New("timestamp must be a positive Unix epoch second")
	}
	upperMethod := strings.ToUpper(strings.TrimSpace(method))
	if !isValidHTTPToken(upperMethod) {
		return SignedRequestHeaders{}, errors.New("invalid HTTP method")
	}
	if !strings.HasPrefix(path, "/") || strings.ContainsAny(path, "?# \t") {
		return SignedRequestHeaders{}, errors.New("path must start with '/' and must not contain query strings, fragments, or whitespace")
	}
	for i := 0; i < len(path); i++ {
		if path[i] < 0x20 || path[i] >= 0x7f {
			return SignedRequestHeaders{}, errors.New("path must contain printable ASCII characters only")
		}
	}
	if canonicalQuery == "?" {
		return SignedRequestHeaders{}, errors.New("canonical query must not be a bare '?'")
	}
	if strings.ContainsAny(canonicalQuery, "# \t") {
		return SignedRequestHeaders{}, errors.New("canonical query must not contain fragments or whitespace")
	}
	for i := 0; i < len(canonicalQuery); i++ {
		if canonicalQuery[i] < 0x20 || canonicalQuery[i] >= 0x7f {
			return SignedRequestHeaders{}, errors.New("canonical query must contain printable ASCII characters only")
		}
	}
	if canonicalQuery != "" && !strings.HasPrefix(canonicalQuery, "?") {
		canonicalQuery = "?" + canonicalQuery
	}

	bodyHash := ""
	if len(body) > 0 {
		sum := sha256.Sum256(body)
		bodyHash = hex.EncodeToString(sum[:])
	}

	tsStr := strconv.FormatInt(timestampUnix, 10)
	canonical := tsStr + "\n" + upperMethod + "\n" + path + "\n" + canonicalQuery + "\n" + bodyHash

	mac := hmac.New(sha256.New, []byte(apiSecret))
	_, _ = mac.Write([]byte(canonical))
	sig := base64.StdEncoding.EncodeToString(mac.Sum(nil))

	return SignedRequestHeaders{
		Authorization:    "HMAC-SHA256 " + apiKey + ":" + sig,
		RequestTimestamp: tsStr,
		Signature:        sig,
		CanonicalString:  canonical,
		BodySHA256:       bodyHash,
	}, nil
}

// VerifyWebhookHeader verifies a Paymos X-Webhook-Signature header value
// against exact raw UTF-8 body bytes, one or more signing secrets, and a
// replay tolerance window in seconds.
func VerifyWebhookHeader(header string, rawBody []byte, secrets []string, nowUnix, maxSkewSeconds int64) (int64, bool) {
	if maxSkewSeconds < MinAllowedTimestampSkewSeconds || maxSkewSeconds > MaxAllowedTimestampSkewSeconds {
		return 0, false
	}
	validSecrets, err := collectAndValidateSecrets("", "", secrets)
	if err != nil {
		return 0, false
	}
	parsed, ok := parseSignatureHeader(header)
	if !ok {
		return 0, false
	}
	if !withinTimestampSkew(nowUnix, parsed.timestamp, maxSkewSeconds) {
		return 0, false
	}
	m := &PaymosWebhook{secrets: validSecrets}
	if !m.verifyHMAC(parsed.timestampStr, rawBody, parsed.v1Digests) {
		return 0, false
	}
	return parsed.timestamp, true
}

func rfc3986Escape(s string) string {
	var b strings.Builder
	const upperHex = "0123456789ABCDEF"
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') ||
			(c >= 'a' && c <= 'z') ||
			(c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.' || c == '~' {
			b.WriteByte(c)
		} else {
			b.WriteByte('%')
			b.WriteByte(upperHex[c>>4])
			b.WriteByte(upperHex[c&0x0f])
		}
	}
	return b.String()
}
