// Package traefik_paymos_webhook provides a zero-dependency, Yaegi-compatible
// Traefik HTTP middleware that verifies Paymos X-Webhook-Signature HMAC-SHA256
// signatures and replay windows at the edge before forwarding requests upstream.
package traefik_paymos_webhook

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	defaultSignatureHeader        = "X-Webhook-Signature"
	defaultVerifiedHeader         = "X-Paymos-Verified"
	defaultMaxTimestampSkewSecond = int64(300)
	minAllowedTimestampSkewSecond = int64(1)
	maxAllowedTimestampSkewSecond = int64(86400)
	defaultMaxBodyBytes           = int64(1048576) // 1 MiB
	minAllowedBodyBytes           = int64(1)
	maxAllowedBodyBytes           = int64(10485760) // 10 MiB

	maxSignatureHeaderBytes = 4096
	maxHeaderNameBytes      = 128
	maxMethodTokenBytes     = 32
	maxSecretsCount         = 16
	maxSignatureSegments    = 32
	maxV1SignaturesPerReq   = 8
	maxTimestampDigits      = 19
)

var (
	problemInvalidSignature = []byte(
		`{"type":"https://paymos.io/docs/errors/codes#invalid_signature","title":"Invalid webhook signature","status":401,"detail":"The X-Webhook-Signature header is missing or invalid.","code":"invalid_signature"}`,
	)
	problemMethodNotAllowed = []byte(
		`{"type":"https://paymos.io/docs/errors/codes#method_not_allowed","title":"Method Not Allowed","status":405,"detail":"HTTP method is not allowed for this webhook endpoint.","code":"method_not_allowed"}`,
	)
	problemPayloadTooLarge = []byte(
		`{"type":"https://paymos.io/docs/errors/codes#payload_too_large","title":"Payload Too Large","status":413,"detail":"The webhook request body exceeds the maximum allowed size.","code":"payload_too_large"}`,
	)
	problemInvalidRequestBody = []byte(
		`{"type":"https://paymos.io/docs/errors/codes#invalid_request_body","title":"Invalid request body","status":400,"detail":"The webhook request body could not be read.","code":"invalid_request_body"}`,
	)
)

// Config holds the Traefik dynamic middleware configuration for Paymos webhook verification.
type Config struct {
	// Secret is a single Paymos webhook signing secret (for example whsec_...).
	Secret string `json:"secret,omitempty"`

	// Secrets is an optional list of active and rotating Paymos webhook signing secrets.
	// Combined and deduplicated with Secret.
	Secrets []string `json:"secrets,omitempty"`

	// SignatureHeader is the incoming request header containing the Paymos signature.
	// Defaults to "X-Webhook-Signature".
	SignatureHeader string `json:"signatureHeader,omitempty"`

	// MaxTimestampSkewSeconds is the maximum allowed absolute clock skew in seconds
	// between the middleware clock and the signature's t= Unix timestamp.
	// Must be within [1, 86400]. Defaults to 300.
	MaxTimestampSkewSeconds int64 `json:"maxTimestampSkewSeconds,omitempty"`

	// MaxBodyBytes is the maximum webhook request body size in bytes read for verification.
	// Must be within [1, 10485760] (10 MiB). Defaults to 1048576 (1 MiB).
	MaxBodyBytes int64 `json:"maxBodyBytes,omitempty"`

	// AllowedMethods lists HTTP methods accepted by the webhook endpoint.
	// Defaults to ["POST"].
	AllowedMethods []string `json:"allowedMethods,omitempty"`

	// VerifiedHeader is the header stripped from every incoming request and set to "true"
	// only after HMAC-SHA256 verification succeeds. Defaults to "X-Paymos-Verified".
	VerifiedHeader string `json:"verifiedHeader,omitempty"`

	// TimestampHeader is an optional header stripped from every incoming request and set
	// to the verified Unix timestamp string after verification succeeds. Disabled when empty.
	TimestampHeader string `json:"timestampHeader,omitempty"`
}

// CreateConfig creates the default middleware configuration.
func CreateConfig() *Config {
	return &Config{
		SignatureHeader:         defaultSignatureHeader,
		MaxTimestampSkewSeconds: defaultMaxTimestampSkewSecond,
		MaxBodyBytes:            defaultMaxBodyBytes,
		AllowedMethods:          []string{http.MethodPost},
		VerifiedHeader:          defaultVerifiedHeader,
		TimestampHeader:         "",
	}
}

// PaymosWebhook is a Traefik HTTP middleware that verifies Paymos webhook signatures.
type PaymosWebhook struct {
	next                    http.Handler
	name                    string
	secrets                 [][]byte
	signatureHeader         string
	verifiedHeader          string
	timestampHeader         string
	maxTimestampSkewSeconds int64
	maxBodyBytes            int64
	allowedMethods          map[string]struct{}
	allowHeader             string
	now                     func() time.Time
}

// New validates the plugin configuration and returns an http.Handler middleware.
func New(ctx context.Context, next http.Handler, config *Config, name string) (http.Handler, error) {
	mw, err := newWithClock(ctx, next, config, name, time.Now)
	if err != nil {
		return nil, err
	}
	return mw, nil
}

func newWithClock(_ context.Context, next http.Handler, config *Config, name string, clock func() time.Time) (*PaymosWebhook, error) {
	if next == nil {
		return nil, errors.New("next handler must not be nil")
	}
	if config == nil {
		return nil, errors.New("config must not be nil")
	}
	if clock == nil {
		clock = time.Now
	}

	secrets, err := collectAndValidateSecrets(config.Secret, config.Secrets)
	if err != nil {
		return nil, err
	}

	if config.MaxTimestampSkewSeconds < minAllowedTimestampSkewSecond || config.MaxTimestampSkewSeconds > maxAllowedTimestampSkewSecond {
		return nil, errors.New("maxTimestampSkewSeconds must be between 1 and 86400")
	}
	if config.MaxBodyBytes < minAllowedBodyBytes || config.MaxBodyBytes > maxAllowedBodyBytes {
		return nil, errors.New("maxBodyBytes must be between 1 and 10485760")
	}

	if err := validateHeaderName(config.SignatureHeader, false); err != nil {
		return nil, errors.New("signatureHeader: " + err.Error())
	}
	sigHeader := http.CanonicalHeaderKey(config.SignatureHeader)

	if err := validateHeaderName(config.VerifiedHeader, true); err != nil {
		return nil, errors.New("verifiedHeader: " + err.Error())
	}
	verHeader := http.CanonicalHeaderKey(config.VerifiedHeader)
	if strings.EqualFold(verHeader, sigHeader) {
		return nil, errors.New("verifiedHeader must not collide with signatureHeader")
	}

	var tsHeader string
	if config.TimestampHeader != "" {
		if err := validateHeaderName(config.TimestampHeader, true); err != nil {
			return nil, errors.New("timestampHeader: " + err.Error())
		}
		tsHeader = http.CanonicalHeaderKey(config.TimestampHeader)
		if strings.EqualFold(tsHeader, sigHeader) {
			return nil, errors.New("timestampHeader must not collide with signatureHeader")
		}
		if strings.EqualFold(tsHeader, verHeader) {
			return nil, errors.New("timestampHeader must not collide with verifiedHeader")
		}
	}

	allowedMethods, allowHeader, err := validateAllowedMethods(config.AllowedMethods)
	if err != nil {
		return nil, err
	}

	return &PaymosWebhook{
		next:                    next,
		name:                    name,
		secrets:                 secrets,
		signatureHeader:         sigHeader,
		verifiedHeader:          verHeader,
		timestampHeader:         tsHeader,
		maxTimestampSkewSeconds: config.MaxTimestampSkewSeconds,
		maxBodyBytes:            config.MaxBodyBytes,
		allowedMethods:          allowedMethods,
		allowHeader:             allowHeader,
		now:                     clock,
	}, nil
}

// ServeHTTP verifies incoming Paymos webhook requests before forwarding them upstream.
func (m *PaymosWebhook) ServeHTTP(rw http.ResponseWriter, req *http.Request) {
	if req == nil {
		writeProblem(rw, http.StatusBadRequest, problemInvalidRequestBody)
		return
	}
	if req.Header == nil {
		req.Header = make(http.Header)
	}

	// Always strip spoofable client-supplied verification headers and hop-by-hop
	// Connection tokens targeting them first on every path.
	deleteHeaderCaseInsensitive(req.Header, m.verifiedHeader)
	if m.timestampHeader != "" {
		deleteHeaderCaseInsensitive(req.Header, m.timestampHeader)
	}
	if req.Trailer != nil {
		deleteHeaderCaseInsensitive(req.Trailer, m.verifiedHeader)
		if m.timestampHeader != "" {
			deleteHeaderCaseInsensitive(req.Trailer, m.timestampHeader)
		}
	}
	scrubConnectionHeader(req.Header, m.verifiedHeader, m.timestampHeader)

	if _, ok := m.allowedMethods[req.Method]; !ok {
		rw.Header().Set("Allow", m.allowHeader)
		writeProblem(rw, http.StatusMethodNotAllowed, problemMethodNotAllowed)
		return
	}

	rawBody, errStatus, errProblem := m.readBoundedBody(req)
	if errStatus != 0 {
		writeProblem(rw, errStatus, errProblem)
		return
	}

	// Clear any HTTP/1.1 or HTTP/2 trailers now that the body is buffered to a fixed length,
	// preventing downstream trailer smuggling of verified headers.
	req.Trailer = nil
	deleteHeaderCaseInsensitive(req.Header, "Trailer")

	sigValues := headerValuesCaseInsensitive(req.Header, m.signatureHeader)
	if len(sigValues) != 1 {
		writeProblem(rw, http.StatusUnauthorized, problemInvalidSignature)
		return
	}

	parsed, ok := parseSignatureHeader(sigValues[0])
	if !ok {
		writeProblem(rw, http.StatusUnauthorized, problemInvalidSignature)
		return
	}

	if !withinTimestampSkew(m.now().Unix(), parsed.timestamp, m.maxTimestampSkewSeconds) {
		writeProblem(rw, http.StatusUnauthorized, problemInvalidSignature)
		return
	}

	if !m.verifyHMAC(parsed.timestampStr, rawBody, parsed.v1Digests) {
		writeProblem(rw, http.StatusUnauthorized, problemInvalidSignature)
		return
	}

	// Restore exact raw request bytes for upstream handlers.
	bodyBytes := rawBody
	req.Body = io.NopCloser(bytes.NewReader(bodyBytes))
	req.ContentLength = int64(len(bodyBytes))
	req.TransferEncoding = nil
	req.GetBody = func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(bodyBytes)), nil
	}

	req.Header.Set(m.verifiedHeader, "true")
	if m.timestampHeader != "" {
		req.Header.Set(m.timestampHeader, parsed.timestampStr)
	}

	m.next.ServeHTTP(rw, req)
}

func (m *PaymosWebhook) readBoundedBody(req *http.Request) ([]byte, int, []byte) {
	if req.Body == nil {
		if req.ContentLength > m.maxBodyBytes {
			return nil, http.StatusRequestEntityTooLarge, problemPayloadTooLarge
		}
		return []byte{}, 0, nil
	}

	origBody := req.Body
	if req.ContentLength > m.maxBodyBytes {
		_ = origBody.Close()
		return nil, http.StatusRequestEntityTooLarge, problemPayloadTooLarge
	}

	rawBody, err := io.ReadAll(io.LimitReader(origBody, m.maxBodyBytes+1))
	_ = origBody.Close()
	if err != nil {
		return nil, http.StatusBadRequest, problemInvalidRequestBody
	}
	if int64(len(rawBody)) > m.maxBodyBytes {
		return nil, http.StatusRequestEntityTooLarge, problemPayloadTooLarge
	}
	return rawBody, 0, nil
}

func (m *PaymosWebhook) verifyHMAC(timestampStr string, rawBody []byte, v1Digests [][]byte) bool {
	prefix := make([]byte, len(timestampStr)+1)
	copy(prefix, timestampStr)
	prefix[len(timestampStr)] = '.'

	// Evaluate every configured secret against every candidate v1 digest without short-circuiting.
	var matched int
	for _, secret := range m.secrets {
		mac := hmac.New(sha256.New, secret)
		_, _ = mac.Write(prefix)
		_, _ = mac.Write(rawBody)
		expected := mac.Sum(nil)

		for _, candidate := range v1Digests {
			matched |= subtle.ConstantTimeCompare(expected, candidate)
		}
	}
	return matched == 1
}

type parsedSignature struct {
	timestamp    int64
	timestampStr string
	v1Digests    [][]byte
}

func parseSignatureHeader(header string) (parsedSignature, bool) {
	if len(header) == 0 || len(header) > maxSignatureHeaderBytes {
		return parsedSignature{}, false
	}

	// Reject any control character (CR/LF/NUL/TAB/DEL) or non-ASCII byte.
	for i := 0; i < len(header); i++ {
		b := header[i]
		if b < 0x20 || b >= 0x7f {
			return parsedSignature{}, false
		}
	}

	parts := strings.Split(header, ",")
	if len(parts) > maxSignatureSegments {
		return parsedSignature{}, false
	}

	var (
		hasTimestamp bool
		timestamp    int64
		timestampStr string
		v1Digests    [][]byte
	)

	for _, rawPart := range parts {
		part := trimASCIISpaces(rawPart)
		if len(part) == 0 {
			return parsedSignature{}, false
		}

		eq := strings.IndexByte(part, '=')
		if eq <= 0 || eq == len(part)-1 {
			return parsedSignature{}, false
		}

		key := part[:eq]
		val := part[eq+1:]

		// Reject whitespace inside key or value.
		if strings.IndexByte(key, ' ') != -1 || strings.IndexByte(val, ' ') != -1 {
			return parsedSignature{}, false
		}

		switch key {
		case "t":
			if hasTimestamp {
				return parsedSignature{}, false
			}
			ts, ok := parseCanonicalUnixTimestamp(val)
			if !ok {
				return parsedSignature{}, false
			}
			hasTimestamp = true
			timestamp = ts
			timestampStr = val

		case "v1":
			if len(v1Digests) >= maxV1SignaturesPerReq {
				return parsedSignature{}, false
			}
			if len(val) != 64 {
				return parsedSignature{}, false
			}
			digest, err := hex.DecodeString(val)
			if err != nil || len(digest) != sha256.Size {
				return parsedSignature{}, false
			}
			v1Digests = append(v1Digests, digest)

		default:
			// Ignore future signature versions only when strictly formatted as v<digits>=<hex>.
			if !isFutureVersionKey(key) || !isValidEvenHex(val) {
				return parsedSignature{}, false
			}
		}
	}

	if !hasTimestamp || len(v1Digests) == 0 {
		return parsedSignature{}, false
	}

	return parsedSignature{
		timestamp:    timestamp,
		timestampStr: timestampStr,
		v1Digests:    v1Digests,
	}, true
}

func parseCanonicalUnixTimestamp(val string) (int64, bool) {
	if len(val) < 1 || len(val) > maxTimestampDigits {
		return 0, false
	}
	if val[0] == '0' {
		return 0, false
	}
	for i := 0; i < len(val); i++ {
		if val[i] < '0' || val[i] > '9' {
			return 0, false
		}
	}
	ts, err := strconv.ParseInt(val, 10, 64)
	if err != nil || ts <= 0 {
		return 0, false
	}
	return ts, true
}

func isFutureVersionKey(key string) bool {
	if len(key) < 2 || key[0] != 'v' || key[1] == '0' {
		return false
	}
	for i := 1; i < len(key); i++ {
		if key[i] < '0' || key[i] > '9' {
			return false
		}
	}
	return true
}

func isValidEvenHex(val string) bool {
	if len(val) < 2 || len(val)%2 != 0 {
		return false
	}
	for i := 0; i < len(val); i++ {
		b := val[i]
		isHex := (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
		if !isHex {
			return false
		}
	}
	return true
}

func trimASCIISpaces(s string) string {
	start := 0
	for start < len(s) && s[start] == ' ' {
		start++
	}
	end := len(s)
	for end > start && s[end-1] == ' ' {
		end--
	}
	return s[start:end]
}

func withinTimestampSkew(nowUnix, tsUnix, maxSkew int64) bool {
	if nowUnix < 0 || tsUnix <= 0 || maxSkew < 0 {
		return false
	}
	if nowUnix >= tsUnix {
		return nowUnix-tsUnix <= maxSkew
	}
	return tsUnix-nowUnix <= maxSkew
}

func collectAndValidateSecrets(single string, multi []string) ([][]byte, error) {
	rawCount := len(multi)
	if single != "" {
		rawCount++
	}
	if rawCount == 0 {
		return nil, errors.New("at least one webhook signing secret must be configured")
	}
	if rawCount > maxSecretsCount {
		return nil, errors.New("too many webhook signing secrets configured (maximum 16)")
	}

	seen := make(map[string]struct{}, rawCount)
	out := make([][]byte, 0, rawCount)

	appendValidated := func(s string) error {
		if err := validateSecret(s); err != nil {
			return err
		}
		if _, dup := seen[s]; dup {
			return nil
		}
		seen[s] = struct{}{}
		out = append(out, []byte(s))
		return nil
	}

	if single != "" {
		if err := appendValidated(single); err != nil {
			return nil, err
		}
	}
	for _, s := range multi {
		if err := appendValidated(s); err != nil {
			return nil, err
		}
	}
	if len(out) == 0 {
		return nil, errors.New("at least one webhook signing secret must be configured")
	}
	return out, nil
}

func validateSecret(s string) error {
	if len(s) == 0 {
		return errors.New("webhook signing secret must not be empty")
	}
	if !utf8.ValidString(s) {
		return errors.New("webhook signing secret must be valid UTF-8")
	}
	if strings.TrimSpace(s) != s {
		return errors.New("webhook signing secret must not have leading or trailing whitespace")
	}
	for _, r := range s {
		if r <= 0x1f || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
			return errors.New("webhook signing secret must not contain control characters")
		}
	}

	lower := strings.ToLower(s)
	if lower == "whsec_" || lower == "whsec_live_" || lower == "whsec_test_" {
		return errors.New("webhook signing secret must include secret material after its prefix")
	}
	disallowedPrefixes := []string{
		"pk_live_",
		"pk_test_",
		"rk_live_",
		"rk_test_",
		"sk_live_",
		"sk_test_",
	}
	for _, prefix := range disallowedPrefixes {
		if strings.HasPrefix(lower, prefix) {
			return errors.New("webhook signing secret must not be a Paymos API key or API secret")
		}
	}
	return nil
}

func validateHeaderName(name string, isOutputHeader bool) error {
	if len(name) == 0 {
		return errors.New("header name must not be empty")
	}
	if len(name) > maxHeaderNameBytes {
		return errors.New("header name exceeds maximum length")
	}
	if !isValidHTTPToken(name) {
		return errors.New("header name must contain only valid HTTP token characters")
	}

	structuralForbidden := []string{
		"Host",
		"Content-Length",
		"Transfer-Encoding",
		"Connection",
		"Keep-Alive",
		"Proxy-Connection",
		"Proxy-Authenticate",
		"Trailer",
		"TE",
		"Upgrade",
	}
	for _, forbidden := range structuralForbidden {
		if strings.EqualFold(name, forbidden) {
			return errors.New("header name collides with a reserved HTTP framing header")
		}
	}

	if isOutputHeader {
		outputForbidden := []string{
			"Authorization",
			"Proxy-Authorization",
			"Cookie",
			"Set-Cookie",
		}
		for _, forbidden := range outputForbidden {
			if strings.EqualFold(name, forbidden) {
				return errors.New("header name collides with a reserved HTTP security header")
			}
		}
	}
	return nil
}

func validateAllowedMethods(methods []string) (map[string]struct{}, string, error) {
	if len(methods) == 0 {
		return nil, "", errors.New("allowedMethods must contain at least one HTTP method")
	}

	allowed := make(map[string]struct{}, len(methods))
	ordered := make([]string, 0, len(methods))

	for _, method := range methods {
		if len(method) == 0 || len(method) > maxMethodTokenBytes || !isValidHTTPToken(method) {
			return nil, "", errors.New("allowedMethods contains an invalid HTTP method token")
		}
		upper := strings.ToUpper(method)
		if _, exists := allowed[upper]; exists {
			continue
		}
		allowed[upper] = struct{}{}
		ordered = append(ordered, upper)
	}

	return allowed, strings.Join(ordered, ", "), nil
}

// isValidHTTPToken validates RFC 9110 section 5.6.2 token characters (tchar).
func isValidHTTPToken(s string) bool {
	if len(s) == 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isTChar(s[i]) {
			return false
		}
	}
	return true
}

func isTChar(b byte) bool {
	if (b >= '0' && b <= '9') || (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') {
		return true
	}
	switch b {
	case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
		return true
	default:
		return false
	}
}

func deleteHeaderCaseInsensitive(h http.Header, target string) {
	h.Del(target)
	for k := range h {
		if strings.EqualFold(k, target) {
			delete(h, k)
		}
	}
}

func scrubConnectionHeader(h http.Header, names ...string) {
	var rawValues []string
	var matchedKeys []string
	for k, vals := range h {
		if strings.EqualFold(k, "Connection") {
			matchedKeys = append(matchedKeys, k)
			rawValues = append(rawValues, vals...)
		}
	}
	if len(matchedKeys) == 0 {
		return
	}
	for _, k := range matchedKeys {
		delete(h, k)
	}

	kept := make([]string, 0, len(rawValues))
	for _, val := range rawValues {
		for _, part := range strings.Split(val, ",") {
			token := strings.Trim(part, " \t")
			if token == "" {
				continue
			}
			drop := false
			for _, name := range names {
				if name != "" && strings.EqualFold(token, name) {
					drop = true
					break
				}
			}
			if !drop {
				kept = append(kept, token)
			}
		}
	}
	if len(kept) > 0 {
		h.Set("Connection", strings.Join(kept, ", "))
	}
}

func headerValuesCaseInsensitive(h http.Header, target string) []string {
	var values []string
	for k, vals := range h {
		if strings.EqualFold(k, target) {
			values = append(values, vals...)
		}
	}
	return values
}

func writeProblem(rw http.ResponseWriter, status int, payload []byte) {
	rw.Header().Set("Content-Type", "application/problem+json; charset=utf-8")
	rw.Header().Set("X-Content-Type-Options", "nosniff")
	rw.Header().Set("Cache-Control", "no-store")
	rw.WriteHeader(status)
	_, _ = rw.Write(payload)
}
