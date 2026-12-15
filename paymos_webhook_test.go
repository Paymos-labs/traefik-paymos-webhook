package traefik_paymos_webhook

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	conformanceWebhookSecret    = "whsec_test_secret"
	conformanceWebhookTimestamp = int64(1700000000)
	conformanceWebhookBody      = `{"event_id":"evt_123","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_123"}}`
	conformanceWebhookSig       = "8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b"
	conformanceWebhookHeader    = "t=1700000000,v1=ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff,v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b"
)

type problemResponse struct {
	Type   string `json:"type"`
	Title  string `json:"title"`
	Status int    `json:"status"`
	Detail string `json:"detail"`
	Code   string `json:"code"`
}

func computeTestWebhookSig(secret string, ts int64, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = fmt.Fprintf(mac, "%d.", ts)
	_, _ = mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil))
}

func fixedClock(unix int64) func() time.Time {
	return func() time.Time {
		return time.Unix(unix, 0).UTC()
	}
}

func newTestMiddleware(t *testing.T, cfg *Config, next http.Handler, nowUnix int64) *PaymosWebhook {
	t.Helper()
	mw, err := newWithClock(context.Background(), next, cfg, "paymos-test", fixedClock(nowUnix))
	if err != nil {
		t.Fatalf("newWithClock returned unexpected error: %v", err)
	}
	return mw
}

func assertSecurityHeaders(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	if got := rec.Header().Get("Content-Type"); got != "application/problem+json; charset=utf-8" {
		t.Fatalf("Content-Type = %q, want %q", got, "application/problem+json; charset=utf-8")
	}
	if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("X-Content-Type-Options = %q, want %q", got, "nosniff")
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q, want %q", got, "no-store")
	}
}

// TestAll20ConformanceVectorsFromContract verifies all 20 vectors from
// testdata/contract.json (3 canonical Merchant API request-signing vectors,
// 1 dual-v1 webhook vector, and 16 TON v1/v2 webhook vectors) and pins the
// canonical outputs directly.
func TestAll20ConformanceVectorsFromContract(t *testing.T) {
	type signingVector struct {
		APIKey        string `json:"api_key"`
		APISecret     string `json:"api_secret"`
		Timestamp     string `json:"timestamp"`
		Method        string `json:"method"`
		Path          string `json:"path"`
		Query         string `json:"query"`
		Body          string `json:"body"`
		BodySHA256    string `json:"body_sha256"`
		Signature     string `json:"signature"`
		Authorization string `json:"authorization"`
	}
	type tonWebhookVector struct {
		Name      string `json:"name"`
		EventID   string `json:"event_id"`
		EventType string `json:"event_type"`
		Version   int    `json:"version"`
		Header    string `json:"header"`
		RawBody   string `json:"raw_body"`
	}
	type contractDoc struct {
		BaseURL string `json:"base_url"`
		Vectors struct {
			PostSigning          signingVector `json:"post_signing"`
			PostEmptyBodySigning signingVector `json:"post_empty_body_signing"`
			GetQuerySigning      signingVector `json:"get_query_signing"`
			Webhook              struct {
				Secret           string `json:"secret"`
				Timestamp        int64  `json:"timestamp"`
				Now              int64  `json:"now"`
				ToleranceSeconds int64  `json:"tolerance_seconds"`
				RawBody          string `json:"raw_body"`
				Signature        string `json:"signature"`
				Header           string `json:"header"`
			} `json:"webhook"`
			TonWebhooks struct {
				Secret  string             `json:"secret"`
				Now     int64              `json:"now"`
				Vectors []tonWebhookVector `json:"vectors"`
			} `json:"ton_webhooks"`
		} `json:"vectors"`
	}

	rawContract, err := os.ReadFile(filepath.Join("testdata", "contract.json"))
	if err != nil {
		t.Fatalf("failed reading testdata/contract.json: %v", err)
	}
	var doc contractDoc
	if err := json.Unmarshal(rawContract, &doc); err != nil {
		t.Fatalf("failed parsing testdata/contract.json: %v", err)
	}
	if doc.BaseURL != CanonicalAPIBaseURL {
		t.Fatalf("contract base_url = %q, want %q", doc.BaseURL, CanonicalAPIBaseURL)
	}
	if len(doc.Vectors.TonWebhooks.Vectors) != 16 {
		t.Fatalf("expected 16 TON webhook vectors in contract.json, got %d", len(doc.Vectors.TonWebhooks.Vectors))
	}

	t.Run("post_signing", func(t *testing.T) {
		v := doc.Vectors.PostSigning
		ts, err := strconv.ParseInt(v.Timestamp, 10, 64)
		if err != nil {
			t.Fatalf("invalid timestamp: %v", err)
		}
		res, err := SignRequest(v.APIKey, v.APISecret, v.Method, v.Path, v.Query, []byte(v.Body), ts)
		if err != nil {
			t.Fatalf("SignRequest error: %v", err)
		}
		if res.BodySHA256 != "e9eb495accbce2a0e95bbe079b9f9e42ccae20371c1516e3ed3036d2a787cf53" || res.BodySHA256 != v.BodySHA256 {
			t.Fatalf("body_sha256 = %q, want %q", res.BodySHA256, v.BodySHA256)
		}
		if res.Signature != "AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=" || res.Signature != v.Signature {
			t.Fatalf("signature = %q, want %q", res.Signature, v.Signature)
		}
		if res.Authorization != "HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=" || res.Authorization != v.Authorization {
			t.Fatalf("authorization = %q, want %q", res.Authorization, v.Authorization)
		}
		if res.RequestTimestamp != "1700000000" {
			t.Fatalf("RequestTimestamp = %q", res.RequestTimestamp)
		}
	})

	t.Run("post_empty_body_signing", func(t *testing.T) {
		v := doc.Vectors.PostEmptyBodySigning
		ts, err := strconv.ParseInt(v.Timestamp, 10, 64)
		if err != nil {
			t.Fatalf("invalid timestamp: %v", err)
		}
		res, err := SignRequest(v.APIKey, v.APISecret, v.Method, v.Path, v.Query, []byte(v.Body), ts)
		if err != nil {
			t.Fatalf("SignRequest error: %v", err)
		}
		if res.BodySHA256 != "" {
			t.Fatalf("expected empty body_sha256, got %q", res.BodySHA256)
		}
		if res.Signature != "3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=" || res.Signature != v.Signature {
			t.Fatalf("signature = %q, want %q", res.Signature, v.Signature)
		}
		if res.Authorization != "HMAC-SHA256 pk_test_key:3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=" || res.Authorization != v.Authorization {
			t.Fatalf("authorization = %q, want %q", res.Authorization, v.Authorization)
		}
	})

	t.Run("get_query_signing", func(t *testing.T) {
		v := doc.Vectors.GetQuerySigning
		q := CanonicalQuery(url.Values{
			"status":     []string{"paid_over", "paid"},
			"project_id": []string{"prj/a"},
			"limit":      []string{"50"},
		})
		if q != v.Query || q != "?limit=50&project_id=prj%2Fa&status=paid&status=paid_over" {
			t.Fatalf("CanonicalQuery = %q, want %q", q, v.Query)
		}
		ts, err := strconv.ParseInt(v.Timestamp, 10, 64)
		if err != nil {
			t.Fatalf("invalid timestamp: %v", err)
		}
		res, err := SignRequest(v.APIKey, v.APISecret, v.Method, v.Path, q, nil, ts)
		if err != nil {
			t.Fatalf("SignRequest error: %v", err)
		}
		if res.Signature != "O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0=" || res.Signature != v.Signature {
			t.Fatalf("signature = %q, want %q", res.Signature, v.Signature)
		}
	})

	t.Run("standard_webhook_dual_v1", func(t *testing.T) {
		wv := doc.Vectors.Webhook
		if wv.Signature != conformanceWebhookSig || wv.Header != conformanceWebhookHeader {
			t.Fatalf("contract webhook vector drift detected")
		}
		ts, ok := VerifyWebhookHeader(wv.Header, []byte(wv.RawBody), []string{wv.Secret}, wv.Now, wv.ToleranceSeconds)
		if !ok || ts != wv.Timestamp {
			t.Fatalf("VerifyWebhookHeader failed: ok=%v ts=%d want=%d", ok, ts, wv.Timestamp)
		}
	})

	cfg := CreateConfig()
	cfg.Secret = doc.Vectors.TonWebhooks.Secret
	cfg.TimestampHeader = "X-Paymos-Verified-Timestamp"
	cfg.EventIDHeader = "X-Paymos-Event-Id"
	cfg.EventTypeHeader = "X-Paymos-Event-Type"

	for _, vec := range doc.Vectors.TonWebhooks.Vectors {
		t.Run("ton_"+vec.Name, func(t *testing.T) {
			var (
				gotBody      []byte
				gotVerified  string
				gotTimestamp string
				gotEventID   string
				gotEventType string
			)
			next := http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
				var rerr error
				gotBody, rerr = io.ReadAll(req.Body)
				if rerr != nil {
					t.Errorf("read downstream body failed: %v", rerr)
				}
				gotVerified = req.Header.Get("X-Paymos-Verified")
				gotTimestamp = req.Header.Get("X-Paymos-Verified-Timestamp")
				gotEventID = req.Header.Get("X-Paymos-Event-Id")
				gotEventType = req.Header.Get("X-Paymos-Event-Type")
				rw.WriteHeader(http.StatusOK)
			})
			mw := newTestMiddleware(t, cfg, next, doc.Vectors.TonWebhooks.Now)

			req := httptest.NewRequest(http.MethodPost, "/webhooks/paymos", strings.NewReader(vec.RawBody))
			req.Header.Set("X-Webhook-Signature", vec.Header)
			rec := httptest.NewRecorder()
			mw.ServeHTTP(rec, req)

			if rec.Code != http.StatusOK {
				t.Fatalf("vector %s failed: status = %d, body = %s", vec.Name, rec.Code, rec.Body.String())
			}
			if string(gotBody) != vec.RawBody {
				t.Fatalf("vector %s body mismatch", vec.Name)
			}
			if gotVerified != "true" || gotTimestamp != "1700000000" {
				t.Fatalf("vector %s headers verified=%q ts=%q", vec.Name, gotVerified, gotTimestamp)
			}
			if gotEventID != vec.EventID || gotEventType != vec.EventType {
				t.Fatalf("vector %s metadata event_id=%q (want %q) event_type=%q (want %q)", vec.Name, gotEventID, vec.EventID, gotEventType, vec.EventType)
			}
		})
	}
}

func TestConformanceGoldenWebhookVector(t *testing.T) {
	cases := []struct {
		name   string
		header string
	}{
		{
			name:   "canonical dual-v1 rotation vector",
			header: conformanceWebhookHeader,
		},
		{
			name:   "single v1 lowercase hex",
			header: fmt.Sprintf("t=%d,v1=%s", conformanceWebhookTimestamp, conformanceWebhookSig),
		},
		{
			name:   "optional ASCII spaces around comma-separated pairs",
			header: fmt.Sprintf(" t=%d, v1=%s ", conformanceWebhookTimestamp, conformanceWebhookSig),
		},
		{
			name:   "future version key ignored when validly formatted",
			header: fmt.Sprintf("t=%d,v1=%s,v2=deadbeef", conformanceWebhookTimestamp, conformanceWebhookSig),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var (
				called          bool
				downstreamBody  []byte
				downstreamLen   int64
				verifiedHeader  string
				timestampHeader string
				eventIDHeader   string
				eventTypeHeader string
			)
			next := http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
				called = true
				var err error
				downstreamBody, err = io.ReadAll(req.Body)
				if err != nil {
					t.Errorf("failed reading restored body: %v", err)
				}
				downstreamLen = req.ContentLength
				verifiedHeader = req.Header.Get("X-Paymos-Verified")
				timestampHeader = req.Header.Get("X-Paymos-Verified-Timestamp")
				eventIDHeader = req.Header.Get("X-Paymos-Event-Id")
				eventTypeHeader = req.Header.Get("X-Paymos-Event-Type")
				rw.WriteHeader(http.StatusNoContent)
			})

			cfg := CreateConfig()
			cfg.Secret = conformanceWebhookSecret
			cfg.TimestampHeader = "X-Paymos-Verified-Timestamp"
			cfg.EventIDHeader = "X-Paymos-Event-Id"
			cfg.EventTypeHeader = "X-Paymos-Event-Type"
			mw := newTestMiddleware(t, cfg, next, conformanceWebhookTimestamp)

			req := httptest.NewRequest(http.MethodPost, "/webhooks/paymos", strings.NewReader(conformanceWebhookBody))
			req.Header.Set("X-Webhook-Signature", tc.header)
			rec := httptest.NewRecorder()

			mw.ServeHTTP(rec, req)

			if rec.Code != http.StatusNoContent {
				t.Fatalf("status = %d, want %d; body = %s", rec.Code, http.StatusNoContent, rec.Body.String())
			}
			if !called {
				t.Fatal("expected downstream handler to be called")
			}
			if string(downstreamBody) != conformanceWebhookBody {
				t.Fatalf("downstream body mismatch: got %q, want %q", string(downstreamBody), conformanceWebhookBody)
			}
			if downstreamLen != int64(len(conformanceWebhookBody)) {
				t.Fatalf("downstream ContentLength = %d, want %d", downstreamLen, len(conformanceWebhookBody))
			}
			if verifiedHeader != "true" {
				t.Fatalf("verifiedHeader = %q, want %q", verifiedHeader, "true")
			}
			if timestampHeader != "1700000000" {
				t.Fatalf("timestampHeader = %q, want %q", timestampHeader, "1700000000")
			}
			if eventIDHeader != "evt_123" || eventTypeHeader != "invoice.paid" {
				t.Fatalf("event metadata headers id=%q type=%q, want evt_123 / invoice.paid", eventIDHeader, eventTypeHeader)
			}
		})
	}
}

func TestSecretRotationMultipleSecrets(t *testing.T) {
	cfg := CreateConfig()
	cfg.Secret = "whsec_primary_active"
	cfg.PreviousSecret = "whsec_previous_slot"
	cfg.Secrets = []string{"whsec_primary_active", "whsec_previous_rotating", "opaque-secret-value"}

	next := http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		rw.WriteHeader(http.StatusOK)
	})
	mw := newTestMiddleware(t, cfg, next, conformanceWebhookTimestamp)
	if len(mw.secrets) != 4 {
		t.Fatalf("expected 4 deduplicated secrets, got %d", len(mw.secrets))
	}

	body := []byte(`{"event_id":"evt_rot","event_type":"invoice.paid"}`)

	for _, secret := range []string{"whsec_primary_active", "whsec_previous_slot", "whsec_previous_rotating", "opaque-secret-value"} {
		sig := computeTestWebhookSig(secret, conformanceWebhookTimestamp, body)
		req := httptest.NewRequest(http.MethodPost, "/webhooks", bytes.NewReader(body))
		req.Header.Set("X-Webhook-Signature", fmt.Sprintf("t=%d,v1=%s", conformanceWebhookTimestamp, sig))
		rec := httptest.NewRecorder()
		mw.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 for configured secret, got %d", rec.Code)
		}
	}

	// Unknown secret must fail.
	badSig := computeTestWebhookSig("whsec_unknown", conformanceWebhookTimestamp, body)
	req := httptest.NewRequest(http.MethodPost, "/webhooks", bytes.NewReader(body))
	req.Header.Set("X-Webhook-Signature", fmt.Sprintf("t=%d,v1=%s", conformanceWebhookTimestamp, badSig))
	rec := httptest.NewRecorder()
	mw.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unknown secret, got %d", rec.Code)
	}
}

func TestTimestampReplayWindowBoundariesAndOverflow(t *testing.T) {
	body := []byte(conformanceWebhookBody)
	next := http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		rw.WriteHeader(http.StatusOK)
	})

	cases := []struct {
		name     string
		nowUnix  int64
		tsUnix   int64
		maxSkew  int64
		wantCode int
	}{
		{"exact match", 1700000000, 1700000000, 300, http.StatusOK},
		{"exact past boundary -300s", 1700000300, 1700000000, 300, http.StatusOK},
		{"past boundary exceeded -301s", 1700000301, 1700000000, 300, http.StatusUnauthorized},
		{"exact future boundary +300s", 1699999700, 1700000000, 300, http.StatusOK},
		{"future boundary exceeded +301s", 1699999699, 1700000000, 300, http.StatusUnauthorized},
		{"minimum skew 1s exact", 1700000001, 1700000000, 1, http.StatusOK},
		{"minimum skew 1s exceeded", 1700000002, 1700000000, 1, http.StatusUnauthorized},
		{"maximum skew 86400s exact", 1700086400, 1700000000, 86400, http.StatusOK},
		{"maximum skew 86400s exceeded", 1700086401, 1700000000, 86400, http.StatusUnauthorized},
		{"max int64 timestamp overflow safe rejection", 1700000000, math.MaxInt64, 300, http.StatusUnauthorized},
		{"max int64 exact clock match", math.MaxInt64, math.MaxInt64, 300, http.StatusOK},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := CreateConfig()
			cfg.Secret = conformanceWebhookSecret
			cfg.MaxTimestampSkewSeconds = tc.maxSkew
			mw := newTestMiddleware(t, cfg, next, tc.nowUnix)

			sig := computeTestWebhookSig(conformanceWebhookSecret, tc.tsUnix, body)
			req := httptest.NewRequest(http.MethodPost, "/webhooks", bytes.NewReader(body))
			req.Header.Set("X-Webhook-Signature", fmt.Sprintf("t=%d,v1=%s", tc.tsUnix, sig))
			rec := httptest.NewRecorder()

			mw.ServeHTTP(rec, req)
			if rec.Code != tc.wantCode {
				t.Fatalf("status = %d, want %d", rec.Code, tc.wantCode)
			}
		})
	}

	if withinTimestampSkew(-1, 1700000000, 300) {
		t.Fatal("negative nowUnix must be rejected")
	}
	if withinTimestampSkew(0, math.MaxInt64, 300) {
		t.Fatal("huge skew from epoch 0 to MaxInt64 must be rejected")
	}
}

func TestBodyPreservationBinaryEmptyAndFramingHeaders(t *testing.T) {
	cases := []struct {
		name    string
		body    []byte
		nilBody bool
		chunked bool
	}{
		{
			name: "non-UTF-8 binary payload preserved byte-for-byte",
			body: []byte{0xff, 0xfe, 0x00, 0x80, 0x01, 0x7f, 0xab, 0xcd},
		},
		{
			name: "empty byte slice body",
			body: []byte{},
		},
		{
			name:    "nil request body treated as empty",
			body:    []byte{},
			nilBody: true,
		},
		{
			name:    "chunked body converted to exact restored body and ContentLength",
			body:    []byte(`{"event_id":"evt_chunked"}`),
			chunked: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var (
				gotFirst    []byte
				gotSecond   []byte
				gotLen      int64
				gotTE       []string
				gotTEHeader string
				gotCLHeader string
			)
			next := http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
				var err error
				gotFirst, err = io.ReadAll(req.Body)
				if err != nil {
					t.Errorf("reading req.Body failed: %v", err)
				}
				gotLen = req.ContentLength
				gotTE = req.TransferEncoding
				gotTEHeader = req.Header.Get("Transfer-Encoding")
				gotCLHeader = req.Header.Get("Content-Length")
				if req.GetBody == nil {
					t.Errorf("expected req.GetBody to be set")
				} else {
					rc, err := req.GetBody()
					if err != nil {
						t.Errorf("req.GetBody returned error: %v", err)
					} else {
						defer rc.Close()
						gotSecond, err = io.ReadAll(rc)
						if err != nil {
							t.Errorf("reading req.GetBody reader failed: %v", err)
						}
					}
				}
				rw.WriteHeader(http.StatusOK)
			})

			cfg := CreateConfig()
			cfg.Secret = conformanceWebhookSecret
			mw := newTestMiddleware(t, cfg, next, conformanceWebhookTimestamp)

			var bodyReader io.Reader
			if !tc.nilBody {
				bodyReader = bytes.NewReader(tc.body)
			}
			req := httptest.NewRequest(http.MethodPost, "/webhooks", bodyReader)
			if tc.nilBody {
				req.Body = nil
				req.ContentLength = 0
			}
			if tc.chunked {
				req.ContentLength = -1
				req.TransferEncoding = []string{"chunked"}
				req.Header.Set("Transfer-Encoding", "chunked")
			}
			sig := computeTestWebhookSig(conformanceWebhookSecret, conformanceWebhookTimestamp, tc.body)
			req.Header.Set("X-Webhook-Signature", fmt.Sprintf("t=%d,v1=%s", conformanceWebhookTimestamp, sig))

			rec := httptest.NewRecorder()
			mw.ServeHTTP(rec, req)

			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200; body = %s", rec.Code, rec.Body.String())
			}
			if !bytes.Equal(gotFirst, tc.body) {
				t.Fatalf("req.Body bytes = %x, want %x", gotFirst, tc.body)
			}
			if !bytes.Equal(gotSecond, tc.body) {
				t.Fatalf("req.GetBody bytes = %x, want %x", gotSecond, tc.body)
			}
			if gotLen != int64(len(tc.body)) {
				t.Fatalf("ContentLength = %d, want %d", gotLen, len(tc.body))
			}
			if len(gotTE) != 0 || gotTEHeader != "" {
				t.Fatalf("TransferEncoding = %v / header=%q, want empty", gotTE, gotTEHeader)
			}
			if gotCLHeader != strconv.Itoa(len(tc.body)) {
				t.Fatalf("Content-Length header = %q, want %d", gotCLHeader, len(tc.body))
			}
		})
	}
}

func TestEventMetadataExtractionHardening(t *testing.T) {
	cases := []struct {
		name     string
		body     []byte
		wantID   string
		wantType string
	}{
		{
			name:     "valid JSON object",
			body:     []byte(`{"event_id":"evt_abc123","event_type":"invoice.paid"}`),
			wantID:   "evt_abc123",
			wantType: "invoice.paid",
		},
		{
			name:     "non-JSON binary payload succeeds without setting metadata",
			body:     []byte{0xff, 0x00, 0x01, 0x02},
			wantID:   "",
			wantType: "",
		},
		{
			name:     "JSON array ignored cleanly",
			body:     []byte(`["not","an","object"]`),
			wantID:   "",
			wantType: "",
		},
		{
			name:     "non-string event_id ignored while valid event_type forwarded",
			body:     []byte(`{"event_id":12345,"event_type":"withdrawal.completed"}`),
			wantID:   "",
			wantType: "withdrawal.completed",
		},
		{
			name:     "CRLF and control characters rejected from metadata headers",
			body:     []byte("{\"event_id\":\"evt_1\\r\\nX-Evil: 1\",\"event_type\":\"invoice\\npaid\"}"),
			wantID:   "",
			wantType: "",
		},
		{
			name:     "leading or trailing whitespace rejected",
			body:     []byte(`{"event_id":" evt_1","event_type":"invoice.paid "}`),
			wantID:   "",
			wantType: "",
		},
		{
			name:     "non-ASCII and overlong >128 bytes rejected",
			body:     []byte(`{"event_id":"` + strings.Repeat("a", 129) + `","event_type":"invoice.paid\u00e9"}`),
			wantID:   "",
			wantType: "",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var gotID, gotType string
			next := http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
				gotID = req.Header.Get("X-Paymos-Event-Id")
				gotType = req.Header.Get("X-Paymos-Event-Type")
				rw.WriteHeader(http.StatusOK)
			})
			cfg := CreateConfig()
			cfg.Secret = conformanceWebhookSecret
			cfg.EventIDHeader = "X-Paymos-Event-Id"
			cfg.EventTypeHeader = "X-Paymos-Event-Type"
			mw := newTestMiddleware(t, cfg, next, conformanceWebhookTimestamp)

			req := httptest.NewRequest(http.MethodPost, "/webhooks", bytes.NewReader(tc.body))
			req.Header.Set("X-Paymos-Event-Id", "spoofed_id")
			req.Header.Set("X-Paymos-Event-Type", "spoofed_type")
			req.Header.Set("X-Webhook-Signature", fmt.Sprintf("t=%d,v1=%s", conformanceWebhookTimestamp, computeTestWebhookSig(conformanceWebhookSecret, conformanceWebhookTimestamp, tc.body)))
			rec := httptest.NewRecorder()
			mw.ServeHTTP(rec, req)

			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200", rec.Code)
			}
			if gotID != tc.wantID || gotType != tc.wantType {
				t.Fatalf("got id=%q type=%q, want id=%q type=%q", gotID, gotType, tc.wantID, tc.wantType)
			}
		})
	}
}

func TestMaxEightV1SignaturesBoundary(t *testing.T) {
	cfg := CreateConfig()
	cfg.Secret = conformanceWebhookSecret
	next := http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		rw.WriteHeader(http.StatusOK)
	})
	mw := newTestMiddleware(t, cfg, next, conformanceWebhookTimestamp)

	dummy := strings.Repeat("a", 64)
	valid := conformanceWebhookSig

	// Exactly 8 v1 entries with the valid signature at index 7 must succeed.
	parts8 := []string{"t=1700000000"}
	for i := 0; i < 7; i++ {
		parts8 = append(parts8, "v1="+dummy)
	}
	parts8 = append(parts8, "v1="+valid)
	req8 := httptest.NewRequest(http.MethodPost, "/webhooks", strings.NewReader(conformanceWebhookBody))
	req8.Header.Set("X-Webhook-Signature", strings.Join(parts8, ","))
	rec8 := httptest.NewRecorder()
	mw.ServeHTTP(rec8, req8)
	if rec8.Code != http.StatusOK {
		t.Fatalf("8 v1 signatures status = %d, want 200", rec8.Code)
	}

	// 9 v1 entries must fail closed with 401.
	parts9 := append([]string{}, parts8...)
	parts9 = append(parts9, "v1="+dummy)
	req9 := httptest.NewRequest(http.MethodPost, "/webhooks", strings.NewReader(conformanceWebhookBody))
	req9.Header.Set("X-Webhook-Signature", strings.Join(parts9, ","))
	rec9 := httptest.NewRecorder()
	mw.ServeHTTP(rec9, req9)
	if rec9.Code != http.StatusUnauthorized {
		t.Fatalf("9 v1 signatures status = %d, want 401", rec9.Code)
	}
}

func TestByteIdentical401AcrossAllFailureModes(t *testing.T) {
	cfg := CreateConfig()
	cfg.Secret = conformanceWebhookSecret

	var nextCalled bool
	next := http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		nextCalled = true
		rw.WriteHeader(http.StatusOK)
	})
	mw := newTestMiddleware(t, cfg, next, conformanceWebhookTimestamp)

	dummyHex := strings.Repeat("0", 64)
	nineV1 := "t=1700000000" + strings.Repeat(",v1="+dummyHex, 9)
	oversizedHeader := "t=1700000000,v1=" + conformanceWebhookSig + ",v2=" + strings.Repeat("ab", 2100)

	cases := []struct {
		name      string
		body      string
		headers   []string
		mixedCase bool
	}{
		{"missing header", conformanceWebhookBody, nil, false},
		{"empty header", conformanceWebhookBody, []string{""}, false},
		{"duplicate signature headers", conformanceWebhookBody, []string{"t=1700000000,v1=" + conformanceWebhookSig, "t=1700000000,v1=" + conformanceWebhookSig}, false},
		{"duplicate mixed-case header map keys", conformanceWebhookBody, []string{"t=1700000000,v1=" + conformanceWebhookSig, "t=1700000000,v1=" + dummyHex}, true},
		{"header longer than 4096 bytes", conformanceWebhookBody, []string{oversizedHeader}, false},
		{"header with CR", conformanceWebhookBody, []string{"t=1700000000,v1=" + conformanceWebhookSig + "\r"}, false},
		{"header with LF", conformanceWebhookBody, []string{"t=1700000000,v1=" + conformanceWebhookSig + "\n"}, false},
		{"header with NUL", conformanceWebhookBody, []string{"t=1700000000\x00,v1=" + conformanceWebhookSig}, false},
		{"header with TAB", conformanceWebhookBody, []string{"t=1700000000,\tv1=" + conformanceWebhookSig}, false},
		{"header with non-ASCII", conformanceWebhookBody, []string{"t=1700000000,v1=" + conformanceWebhookSig + "\u00e9"}, false},
		{"leading comma", conformanceWebhookBody, []string{",t=1700000000,v1=" + conformanceWebhookSig}, false},
		{"trailing comma", conformanceWebhookBody, []string{"t=1700000000,v1=" + conformanceWebhookSig + ","}, false},
		{"empty middle segment", conformanceWebhookBody, []string{"t=1700000000,,v1=" + conformanceWebhookSig}, false},
		{"segment missing equals", conformanceWebhookBody, []string{"t=1700000000,bogus,v1=" + conformanceWebhookSig}, false},
		{"segment empty key", conformanceWebhookBody, []string{"=1700000000,v1=" + conformanceWebhookSig}, false},
		{"segment empty value", conformanceWebhookBody, []string{"t=1700000000,v1="}, false},
		{"space inside key", conformanceWebhookBody, []string{"t =1700000000,v1=" + conformanceWebhookSig}, false},
		{"space inside value", conformanceWebhookBody, []string{"t= 1700000000,v1=" + conformanceWebhookSig}, false},
		{"missing timestamp", conformanceWebhookBody, []string{"v1=" + conformanceWebhookSig}, false},
		{"duplicate timestamp", conformanceWebhookBody, []string{"t=1700000000,t=1700000000,v1=" + conformanceWebhookSig}, false},
		{"zero timestamp", conformanceWebhookBody, []string{"t=0,v1=" + conformanceWebhookSig}, false},
		{"leading-zero timestamp", conformanceWebhookBody, []string{"t=01700000000,v1=" + conformanceWebhookSig}, false},
		{"negative timestamp", conformanceWebhookBody, []string{"t=-1700000000,v1=" + conformanceWebhookSig}, false},
		{"plus-prefixed timestamp", conformanceWebhookBody, []string{"t=+1700000000,v1=" + conformanceWebhookSig}, false},
		{"non-digit timestamp", conformanceWebhookBody, []string{"t=170000000a,v1=" + conformanceWebhookSig}, false},
		{"int64 overflow timestamp", conformanceWebhookBody, []string{"t=9999999999999999999,v1=" + conformanceWebhookSig}, false},
		{"20-digit timestamp", conformanceWebhookBody, []string{"t=12345678901234567890,v1=" + conformanceWebhookSig}, false},
		{"missing v1", conformanceWebhookBody, []string{"t=1700000000,v2=deadbeef"}, false},
		{"v1 uppercase hex rejected", conformanceWebhookBody, []string{"t=1700000000,v1=" + strings.ToUpper(conformanceWebhookSig)}, false},
		{"v1 too short (63 hex)", conformanceWebhookBody, []string{"t=1700000000,v1=" + conformanceWebhookSig[:63]}, false},
		{"v1 too long (65 hex)", conformanceWebhookBody, []string{"t=1700000000,v1=" + conformanceWebhookSig + "a"}, false},
		{"v1 non-hex", conformanceWebhookBody, []string{"t=1700000000,v1=" + strings.Repeat("g", 64)}, false},
		{"uppercase key V1", conformanceWebhookBody, []string{"t=1700000000,V1=" + conformanceWebhookSig}, false},
		{"more than 8 v1 signatures", conformanceWebhookBody, []string{nineV1}, false},
		{"unknown garbage key", conformanceWebhookBody, []string{"t=1700000000,v1=" + conformanceWebhookSig + ",foo=bar"}, false},
		{"invalid future version v0", conformanceWebhookBody, []string{"t=1700000000,v1=" + conformanceWebhookSig + ",v0=deadbeef"}, false},
		{"invalid future version v01", conformanceWebhookBody, []string{"t=1700000000,v1=" + conformanceWebhookSig + ",v01=deadbeef"}, false},
		{"invalid future version odd hex", conformanceWebhookBody, []string{"t=1700000000,v1=" + conformanceWebhookSig + ",v2=abc"}, false},
		{"invalid future version non-hex", conformanceWebhookBody, []string{"t=1700000000,v1=" + conformanceWebhookSig + ",v2=zzzz"}, false},
		{"expired past timestamp", conformanceWebhookBody, []string{fmt.Sprintf("t=%d,v1=%s", conformanceWebhookTimestamp-301, computeTestWebhookSig(conformanceWebhookSecret, conformanceWebhookTimestamp-301, []byte(conformanceWebhookBody)))}, false},
		{"expired future timestamp", conformanceWebhookBody, []string{fmt.Sprintf("t=%d,v1=%s", conformanceWebhookTimestamp+301, computeTestWebhookSig(conformanceWebhookSecret, conformanceWebhookTimestamp+301, []byte(conformanceWebhookBody)))}, false},
		{"wrong secret HMAC", conformanceWebhookBody, []string{fmt.Sprintf("t=%d,v1=%s", conformanceWebhookTimestamp, computeTestWebhookSig("whsec_wrong", conformanceWebhookTimestamp, []byte(conformanceWebhookBody)))}, false},
		{"tampered body", conformanceWebhookBody + " ", []string{"t=1700000000,v1=" + conformanceWebhookSig}, false},
	}

	const wantBody = `{"type":"https://paymos.io/docs/errors/codes#invalid_signature","title":"Invalid webhook signature","status":401,"detail":"The X-Webhook-Signature header is missing or invalid.","code":"invalid_signature"}`

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			nextCalled = false
			req := httptest.NewRequest(http.MethodPost, "/webhooks/paymos", strings.NewReader(tc.body))
			if tc.mixedCase && len(tc.headers) == 2 {
				req.Header["X-Webhook-Signature"] = []string{tc.headers[0]}
				req.Header["x-webhook-signature"] = []string{tc.headers[1]}
			} else {
				for _, hv := range tc.headers {
					req.Header.Add("X-Webhook-Signature", hv)
				}
			}

			rec := httptest.NewRecorder()
			mw.ServeHTTP(rec, req)

			if nextCalled {
				t.Fatal("downstream handler must not be called on signature failure")
			}
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("status = %d, want 401", rec.Code)
			}
			assertSecurityHeaders(t, rec)
			if rec.Body.String() != wantBody {
				t.Fatalf("401 body mismatch:\n got: %s\nwant: %s", rec.Body.String(), wantBody)
			}
			if strings.Contains(rec.Body.String(), conformanceWebhookSecret) || strings.Contains(rec.Body.String(), conformanceWebhookSig) {
				t.Fatal("401 body leaked secret or signature material")
			}
		})
	}
}

func TestHeaderSpoofingPrevention(t *testing.T) {
	t.Run("spoofed verified and metadata headers stripped on invalid signature", func(t *testing.T) {
		cfg := CreateConfig()
		cfg.Secret = conformanceWebhookSecret
		cfg.TimestampHeader = "X-Paymos-Verified-Timestamp"
		cfg.EventIDHeader = "X-Paymos-Event-Id"
		cfg.EventTypeHeader = "X-Paymos-Event-Type"

		next := http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
			t.Error("next handler must not run on invalid signature")
			rw.WriteHeader(http.StatusOK)
		})
		mw := newTestMiddleware(t, cfg, next, conformanceWebhookTimestamp)

		req := httptest.NewRequest(http.MethodPost, "/webhooks", strings.NewReader(conformanceWebhookBody))
		req.Header.Set("X-Paymos-Verified", "true")
		req.Header["x-paymos-verified"] = []string{"true"}
		req.Header.Set("X-Paymos-Verified-Timestamp", "9999999999")
		req.Header.Set("X-Paymos-Event-Id", "evt_spoofed")
		req.Header.Set("X-Paymos-Event-Type", "invoice.paid")
		rec := httptest.NewRecorder()

		mw.ServeHTTP(rec, req)

		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("status = %d, want 401", rec.Code)
		}
		for _, hdr := range []string{"X-Paymos-Verified", "X-Paymos-Verified-Timestamp", "X-Paymos-Event-Id", "X-Paymos-Event-Type"} {
			if len(headerValuesCaseInsensitive(req.Header, hdr)) != 0 {
				t.Fatalf("spoofed %s header was not stripped: %v", hdr, req.Header)
			}
		}
	})

	t.Run("spoofed verified headers stripped on 405 method rejection", func(t *testing.T) {
		cfg := CreateConfig()
		cfg.Secret = conformanceWebhookSecret
		cfg.EventIDHeader = "X-Paymos-Event-Id"
		mw := newTestMiddleware(t, cfg, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}), conformanceWebhookTimestamp)

		req := httptest.NewRequest(http.MethodGet, "/webhooks", nil)
		req.Header["x-paymos-verified"] = []string{"true"}
		req.Header["x-paymos-event-id"] = []string{"evt_spoof"}
		rec := httptest.NewRecorder()
		mw.ServeHTTP(rec, req)

		if rec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("status = %d, want 405", rec.Code)
		}
		if len(headerValuesCaseInsensitive(req.Header, "X-Paymos-Verified")) != 0 || len(headerValuesCaseInsensitive(req.Header, "X-Paymos-Event-Id")) != 0 {
			t.Fatal("spoofed headers were not stripped before method check")
		}
	})

	t.Run("spoofed verified headers overwritten after valid signature", func(t *testing.T) {
		var gotVerified, gotTs, gotID, gotType string
		next := http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
			gotVerified = req.Header.Get("X-Paymos-Verified")
			gotTs = req.Header.Get("X-Paymos-Verified-Timestamp")
			gotID = req.Header.Get("X-Paymos-Event-Id")
			gotType = req.Header.Get("X-Paymos-Event-Type")
			rw.WriteHeader(http.StatusOK)
		})

		cfg := CreateConfig()
		cfg.Secret = conformanceWebhookSecret
		cfg.TimestampHeader = "X-Paymos-Verified-Timestamp"
		cfg.EventIDHeader = "X-Paymos-Event-Id"
		cfg.EventTypeHeader = "X-Paymos-Event-Type"
		mw := newTestMiddleware(t, cfg, next, conformanceWebhookTimestamp)

		req := httptest.NewRequest(http.MethodPost, "/webhooks", strings.NewReader(conformanceWebhookBody))
		req.Header.Set("X-Paymos-Verified", "evil")
		req.Header.Set("X-Paymos-Verified-Timestamp", "9999999999")
		req.Header.Set("X-Paymos-Event-Id", "evil_id")
		req.Header.Set("X-Paymos-Event-Type", "evil_type")
		req.Header.Set("X-Webhook-Signature", conformanceWebhookHeader)
		rec := httptest.NewRecorder()

		mw.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rec.Code)
		}
		if gotVerified != "true" || gotTs != "1700000000" || gotID != "evt_123" || gotType != "invoice.paid" {
			t.Fatalf("got verified=%q ts=%q id=%q type=%q", gotVerified, gotTs, gotID, gotType)
		}
	})

	t.Run("default empty optional headers add only X-Paymos-Verified", func(t *testing.T) {
		var gotHeaders http.Header
		next := http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
			gotHeaders = req.Header.Clone()
			rw.WriteHeader(http.StatusOK)
		})

		cfg := CreateConfig()
		cfg.Secret = conformanceWebhookSecret
		mw := newTestMiddleware(t, cfg, next, conformanceWebhookTimestamp)

		req := httptest.NewRequest(http.MethodPost, "/webhooks", strings.NewReader(conformanceWebhookBody))
		req.Header.Set("X-Webhook-Signature", conformanceWebhookHeader)
		rec := httptest.NewRecorder()
		mw.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rec.Code)
		}
		if gotHeaders.Get("X-Paymos-Verified") != "true" {
			t.Fatalf("X-Paymos-Verified = %q, want true", gotHeaders.Get("X-Paymos-Verified"))
		}
		if gotHeaders.Get("X-Paymos-Verified-Timestamp") != "" || gotHeaders.Get("X-Paymos-Event-Id") != "" || gotHeaders.Get("X-Paymos-Event-Type") != "" {
			t.Fatal("unexpected optional headers set when disabled")
		}
	})

	t.Run("incoming HTTP trailers and Trailer header cleared before downstream", func(t *testing.T) {
		var (
			gotTrailer       http.Header
			gotTrailerHeader []string
			gotVerified      string
			gotTs            string
		)
		next := http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
			gotTrailer = req.Trailer
			gotTrailerHeader = headerValuesCaseInsensitive(req.Header, "Trailer")
			gotVerified = req.Header.Get("X-Paymos-Verified")
			gotTs = req.Header.Get("X-Paymos-Verified-Timestamp")
			rw.WriteHeader(http.StatusOK)
		})

		cfg := CreateConfig()
		cfg.Secret = conformanceWebhookSecret
		cfg.TimestampHeader = "X-Paymos-Verified-Timestamp"
		mw := newTestMiddleware(t, cfg, next, conformanceWebhookTimestamp)

		req := httptest.NewRequest(http.MethodPost, "/webhooks", strings.NewReader(conformanceWebhookBody))
		req.Header.Set("X-Webhook-Signature", conformanceWebhookHeader)
		req.Header.Set("Trailer", "X-Paymos-Verified, X-Paymos-Verified-Timestamp")
		req.Trailer = http.Header{
			"X-Paymos-Verified":           []string{"spoofed"},
			"X-Paymos-Verified-Timestamp": []string{"9999999999"},
			"X-Custom-Trailer":            []string{"value"},
		}
		rec := httptest.NewRecorder()
		mw.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rec.Code)
		}
		if gotTrailer != nil {
			t.Fatalf("expected req.Trailer to be nil downstream, got %v", gotTrailer)
		}
		if len(gotTrailerHeader) != 0 {
			t.Fatalf("expected Trailer header to be stripped downstream, got %v", gotTrailerHeader)
		}
		if gotVerified != "true" || gotTs != "1700000000" {
			t.Fatalf("got verified=%q ts=%q, want true / 1700000000", gotVerified, gotTs)
		}
	})

	t.Run("Connection header tokens targeting managed headers are scrubbed while preserving keep-alive", func(t *testing.T) {
		var (
			gotConn     []string
			gotVerified string
			gotTs       string
		)
		next := http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
			gotConn = headerValuesCaseInsensitive(req.Header, "Connection")
			gotVerified = req.Header.Get("X-Paymos-Verified")
			gotTs = req.Header.Get("X-Paymos-Verified-Timestamp")
			rw.WriteHeader(http.StatusOK)
		})

		cfg := CreateConfig()
		cfg.Secret = conformanceWebhookSecret
		cfg.TimestampHeader = "X-Paymos-Verified-Timestamp"
		cfg.EventIDHeader = "X-Paymos-Event-Id"
		mw := newTestMiddleware(t, cfg, next, conformanceWebhookTimestamp)

		req := httptest.NewRequest(http.MethodPost, "/webhooks", strings.NewReader(conformanceWebhookBody))
		req.Header.Set("X-Webhook-Signature", conformanceWebhookHeader)
		req.Header.Set("Connection", "keep-alive, X-Paymos-Verified, x-paymos-verified-timestamp, X-Paymos-Event-Id")
		rec := httptest.NewRecorder()
		mw.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rec.Code)
		}
		if len(gotConn) != 1 || gotConn[0] != "keep-alive" {
			t.Fatalf("Connection header = %v, want [keep-alive]", gotConn)
		}
		if gotVerified != "true" || gotTs != "1700000000" {
			t.Fatalf("got verified=%q ts=%q, want true / 1700000000", gotVerified, gotTs)
		}
	})

	t.Run("Connection header removed completely when only managed header tokens present", func(t *testing.T) {
		var gotConn []string
		next := http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
			gotConn = headerValuesCaseInsensitive(req.Header, "Connection")
			rw.WriteHeader(http.StatusOK)
		})

		cfg := CreateConfig()
		cfg.Secret = conformanceWebhookSecret
		mw := newTestMiddleware(t, cfg, next, conformanceWebhookTimestamp)

		req := httptest.NewRequest(http.MethodPost, "/webhooks", strings.NewReader(conformanceWebhookBody))
		req.Header.Set("X-Webhook-Signature", conformanceWebhookHeader)
		req.Header["connection"] = []string{"X-Paymos-Verified, x-paymos-verified"}
		rec := httptest.NewRecorder()
		mw.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rec.Code)
		}
		if len(gotConn) != 0 {
			t.Fatalf("expected Connection header to be deleted, got %v", gotConn)
		}
	})

	t.Run("Connection header with non-canonical keys preserves other tokens", func(t *testing.T) {
		var gotConn []string
		next := http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
			gotConn = headerValuesCaseInsensitive(req.Header, "Connection")
			rw.WriteHeader(http.StatusOK)
		})

		cfg := CreateConfig()
		cfg.Secret = conformanceWebhookSecret
		cfg.TimestampHeader = "X-Paymos-Verified-Timestamp"
		mw := newTestMiddleware(t, cfg, next, conformanceWebhookTimestamp)

		req := httptest.NewRequest(http.MethodPost, "/webhooks", strings.NewReader(conformanceWebhookBody))
		req.Header.Set("X-Webhook-Signature", conformanceWebhookHeader)
		req.Header["connection"] = []string{"keep-alive, X-Paymos-Verified"}
		req.Header["Connection"] = []string{"x-paymos-verified-timestamp, close"}
		rec := httptest.NewRecorder()
		mw.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rec.Code)
		}
		if len(gotConn) != 1 || (gotConn[0] != "keep-alive, close" && gotConn[0] != "close, keep-alive") {
			t.Fatalf("Connection header = %v, want keep-alive and close preserved", gotConn)
		}
	})
}

type failingReadCloser struct {
	err    error
	closed bool
}

func (f *failingReadCloser) Read(_ []byte) (int, error) {
	return 0, f.err
}

func (f *failingReadCloser) Close() error {
	f.closed = true
	return nil
}

func TestBodySizeLimitsReadErrorsAndFailClosed(t *testing.T) {
	const limit = int64(64)

	cfg := CreateConfig()
	cfg.Secret = conformanceWebhookSecret
	cfg.MaxBodyBytes = limit

	next := http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		rw.WriteHeader(http.StatusOK)
	})
	mw := newTestMiddleware(t, cfg, next, conformanceWebhookTimestamp)

	t.Run("exact MaxBodyBytes allowed", func(t *testing.T) {
		body := bytes.Repeat([]byte("x"), int(limit))
		req := httptest.NewRequest(http.MethodPost, "/webhooks", bytes.NewReader(body))
		req.Header.Set("X-Webhook-Signature", fmt.Sprintf("t=%d,v1=%s", conformanceWebhookTimestamp, computeTestWebhookSig(conformanceWebhookSecret, conformanceWebhookTimestamp, body)))
		rec := httptest.NewRecorder()
		mw.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rec.Code)
		}
	})

	t.Run("MaxBodyBytes + 1 with known ContentLength returns 413 RFC 9457", func(t *testing.T) {
		body := bytes.Repeat([]byte("x"), int(limit)+1)
		req := httptest.NewRequest(http.MethodPost, "/webhooks", bytes.NewReader(body))
		req.Header.Set("X-Webhook-Signature", fmt.Sprintf("t=%d,v1=%s", conformanceWebhookTimestamp, computeTestWebhookSig(conformanceWebhookSecret, conformanceWebhookTimestamp, body)))
		rec := httptest.NewRecorder()
		mw.ServeHTTP(rec, req)

		if rec.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("status = %d, want 413", rec.Code)
		}
		assertSecurityHeaders(t, rec)
		var p problemResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &p); err != nil {
			t.Fatalf("invalid problem JSON: %v", err)
		}
		if p.Status != 413 || p.Code != "payload_too_large" || p.Type != "https://paymos.io/docs/errors/codes#payload_too_large" {
			t.Fatalf("unexpected problem payload: %+v", p)
		}
	})

	t.Run("MaxBodyBytes + 1 with chunked ContentLength -1 returns 413 RFC 9457", func(t *testing.T) {
		body := bytes.Repeat([]byte("y"), int(limit)+1)
		req := httptest.NewRequest(http.MethodPost, "/webhooks", bytes.NewReader(body))
		req.ContentLength = -1
		req.TransferEncoding = []string{"chunked"}
		rec := httptest.NewRecorder()
		mw.ServeHTTP(rec, req)

		if rec.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("status = %d, want 413", rec.Code)
		}
		assertSecurityHeaders(t, rec)
		var p problemResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &p); err != nil {
			t.Fatalf("invalid problem JSON: %v", err)
		}
		if p.Code != "payload_too_large" {
			t.Fatalf("code = %q, want payload_too_large", p.Code)
		}
	})

	t.Run("preceding http.MaxBytesReader maps to 413 RFC 9457", func(t *testing.T) {
		body := bytes.Repeat([]byte("z"), 32)
		req := httptest.NewRequest(http.MethodPost, "/webhooks", bytes.NewReader(body))
		rec := httptest.NewRecorder()
		req.Body = http.MaxBytesReader(rec, req.Body, 16)
		req.ContentLength = -1
		mw.ServeHTTP(rec, req)

		if rec.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("status = %d, want 413", rec.Code)
		}
		assertSecurityHeaders(t, rec)
		var p problemResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &p); err != nil {
			t.Fatalf("invalid problem JSON: %v", err)
		}
		if p.Code != "payload_too_large" {
			t.Fatalf("code = %q, want payload_too_large", p.Code)
		}
	})

	t.Run("nil body with ContentLength exceeding limit returns 413", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/webhooks", nil)
		req.Body = nil
		req.ContentLength = limit + 10
		rec := httptest.NewRecorder()
		mw.ServeHTTP(rec, req)
		if rec.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("status = %d, want 413", rec.Code)
		}
	})

	t.Run("body read error returns 400 RFC 9457 without leaking internal error", func(t *testing.T) {
		sentinel := "sensitive_stream_reset_details_do_not_expose"
		badBody := &failingReadCloser{err: errors.New(sentinel)}
		req := httptest.NewRequest(http.MethodPost, "/webhooks", nil)
		req.Body = badBody
		req.ContentLength = -1
		rec := httptest.NewRecorder()

		mw.ServeHTTP(rec, req)

		if !badBody.closed {
			t.Fatal("expected original body to be closed on read error")
		}
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("status = %d, want 400", rec.Code)
		}
		assertSecurityHeaders(t, rec)
		if strings.Contains(rec.Body.String(), sentinel) {
			t.Fatalf("400 response leaked raw error string: %s", rec.Body.String())
		}
		var p problemResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &p); err != nil {
			t.Fatalf("invalid problem JSON: %v", err)
		}
		if p.Status != 400 || p.Code != "invalid_request_body" || p.Type != "https://paymos.io/docs/errors/codes#invalid_request_body" {
			t.Fatalf("unexpected problem payload: %+v", p)
		}
	})

	t.Run("nil request returns 400 safely without panicking", func(t *testing.T) {
		rec := httptest.NewRecorder()
		mw.ServeHTTP(rec, nil)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("status = %d, want 400", rec.Code)
		}
		assertSecurityHeaders(t, rec)
	})

	t.Run("uninitialized and out-of-bounds handler fails closed with 500", func(t *testing.T) {
		var uninit PaymosWebhook
		req := httptest.NewRequest(http.MethodPost, "/webhooks", strings.NewReader(`{}`))
		rec := httptest.NewRecorder()
		uninit.ServeHTTP(rec, req)
		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("uninitialized status = %d, want 500", rec.Code)
		}
		assertSecurityHeaders(t, rec)
		var p problemResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &p); err != nil {
			t.Fatalf("invalid problem JSON: %v", err)
		}
		if p.Code != "misconfigured_middleware" {
			t.Fatalf("code = %q, want misconfigured_middleware", p.Code)
		}

		corrupted := *mw
		corrupted.maxBodyBytes = math.MaxInt64
		rec2 := httptest.NewRecorder()
		req2 := httptest.NewRequest(http.MethodPost, "/webhooks", strings.NewReader(`{}`))
		corrupted.ServeHTTP(rec2, req2)
		if rec2.Code != http.StatusInternalServerError {
			t.Fatalf("corrupted status = %d, want 500", rec2.Code)
		}
	})
}

func TestMethodEnforcement(t *testing.T) {
	cfg := CreateConfig()
	cfg.Secret = conformanceWebhookSecret
	mw := newTestMiddleware(t, cfg, http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		rw.WriteHeader(http.StatusOK)
	}), conformanceWebhookTimestamp)

	for _, method := range []string{http.MethodGet, http.MethodPut, http.MethodDelete, http.MethodHead, http.MethodOptions, "post"} {
		t.Run("reject "+method, func(t *testing.T) {
			req := httptest.NewRequest(method, "/webhooks", nil)
			rec := httptest.NewRecorder()
			mw.ServeHTTP(rec, req)

			if rec.Code != http.StatusMethodNotAllowed {
				t.Fatalf("method %q status = %d, want 405", method, rec.Code)
			}
			if gotAllow := rec.Header().Get("Allow"); gotAllow != "POST" {
				t.Fatalf("Allow = %q, want %q", gotAllow, "POST")
			}
			assertSecurityHeaders(t, rec)
			var p problemResponse
			if err := json.Unmarshal(rec.Body.Bytes(), &p); err != nil {
				t.Fatalf("invalid problem JSON: %v", err)
			}
			if p.Status != 405 || p.Code != "method_not_allowed" || p.Type != "https://paymos.io/docs/errors/codes#method_not_allowed" {
				t.Fatalf("unexpected problem payload: %+v", p)
			}
		})
	}

	t.Run("custom allowedMethods normalized and deduplicated", func(t *testing.T) {
		customCfg := CreateConfig()
		customCfg.Secret = conformanceWebhookSecret
		customCfg.AllowedMethods = []string{"POST", "put", "POST"}
		customMW := newTestMiddleware(t, customCfg, http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
			rw.WriteHeader(http.StatusOK)
		}), conformanceWebhookTimestamp)

		reqGet := httptest.NewRequest(http.MethodGet, "/webhooks", nil)
		recGet := httptest.NewRecorder()
		customMW.ServeHTTP(recGet, reqGet)
		if recGet.Code != http.StatusMethodNotAllowed || recGet.Header().Get("Allow") != "POST, PUT" {
			t.Fatalf("GET got status=%d Allow=%q, want 405 and 'POST, PUT'", recGet.Code, recGet.Header().Get("Allow"))
		}

		reqPut := httptest.NewRequest(http.MethodPut, "/webhooks", strings.NewReader(conformanceWebhookBody))
		reqPut.Header.Set("X-Webhook-Signature", conformanceWebhookHeader)
		recPut := httptest.NewRecorder()
		customMW.ServeHTTP(recPut, reqPut)
		if recPut.Code != http.StatusOK {
			t.Fatalf("PUT status = %d, want 200", recPut.Code)
		}
	})
}

func TestConfigValidationFailClosed(t *testing.T) {
	noop := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})

	validConfig := func() *Config {
		cfg := CreateConfig()
		cfg.Secret = conformanceWebhookSecret
		return cfg
	}

	t.Run("nil next handler", func(t *testing.T) {
		if _, err := New(context.Background(), nil, validConfig(), "test"); err == nil {
			t.Fatal("expected error for nil next handler")
		}
	})

	t.Run("nil config", func(t *testing.T) {
		if _, err := New(context.Background(), noop, nil, "test"); err == nil {
			t.Fatal("expected error for nil config")
		}
	})

	cases := []struct {
		name   string
		mutate func(*Config)
		leak   string
	}{
		{"empty secrets", func(c *Config) { c.Secret = ""; c.PreviousSecret = ""; c.Secrets = nil }, ""},
		{"whitespace-only secret", func(c *Config) { c.Secret = "   " }, ""},
		{"leading space secret", func(c *Config) { c.Secret = " whsec_abc123" }, "whsec_abc123"},
		{"trailing space secret", func(c *Config) { c.Secret = "whsec_abc123 " }, "whsec_abc123"},
		{"newline in secret", func(c *Config) { c.Secret = "whsec_abc\n123" }, "whsec_abc"},
		{"carriage return in secret", func(c *Config) { c.Secret = "whsec_abc\r123" }, "whsec_abc"},
		{"NUL in secret", func(c *Config) { c.Secret = "whsec_abc\x00123" }, "whsec_abc"},
		{"DEL in secret", func(c *Config) { c.Secret = "whsec_abc\x7f123" }, "whsec_abc"},
		{"C1 control in secret", func(c *Config) { c.Secret = "whsec_abc\u0085123" }, "whsec_abc"},
		{"invalid UTF-8 in secret", func(c *Config) { c.Secret = "whsec_\xff\xfe" }, "whsec_"},
		{"invalid previousSecret", func(c *Config) { c.PreviousSecret = "pk_live_oops" }, "pk_live_oops"},
		{"empty entry inside secrets slice", func(c *Config) { c.Secrets = []string{""} }, ""},
		{"bare whsec_ prefix", func(c *Config) { c.Secret = "whsec_" }, ""},
		{"bare whsec_live_ prefix", func(c *Config) { c.Secret = "whsec_live_" }, ""},
		{"bare whsec_test_ prefix", func(c *Config) { c.Secret = "whsec_test_" }, ""},
		{"bare uppercase WHSEC_LIVE_ prefix", func(c *Config) { c.Secret = "WHSEC_LIVE_" }, ""},
		{"bare uppercase WHSEC_TEST_ prefix", func(c *Config) { c.Secret = "WHSEC_TEST_" }, ""},
		{"pk_live_ API key rejected", func(c *Config) { c.Secret = "pk_live_1234567890" }, "pk_live_1234567890"},
		{"pk_test_ API key rejected", func(c *Config) { c.Secret = "pk_test_1234567890" }, "pk_test_1234567890"},
		{"rk_live_ payout key rejected", func(c *Config) { c.Secret = "rk_live_1234567890" }, "rk_live_1234567890"},
		{"rk_test_ payout key rejected", func(c *Config) { c.Secret = "rk_test_1234567890" }, "rk_test_1234567890"},
		{"sk_live_ secret key rejected", func(c *Config) { c.Secret = "sk_live_1234567890" }, "sk_live_1234567890"},
		{"sk_test_ secret key rejected", func(c *Config) { c.Secret = "sk_test_1234567890" }, "sk_test_1234567890"},
		{"wgt_ widget token rejected", func(c *Config) { c.Secret = "wgt_1234567890" }, "wgt_1234567890"},
		{"uppercase PK_LIVE_ rejected", func(c *Config) { c.Secret = "PK_LIVE_1234567890" }, "PK_LIVE_1234567890"},
		{"too many secrets (>16)", func(c *Config) {
			c.Secret = ""
			c.Secrets = make([]string, 17)
			for i := range c.Secrets {
				c.Secrets[i] = fmt.Sprintf("whsec_rot_%d", i)
			}
		}, ""},
		{"skew 0", func(c *Config) { c.MaxTimestampSkewSeconds = 0 }, ""},
		{"skew negative", func(c *Config) { c.MaxTimestampSkewSeconds = -10 }, ""},
		{"skew > 86400", func(c *Config) { c.MaxTimestampSkewSeconds = 86401 }, ""},
		{"maxBodyBytes 0", func(c *Config) { c.MaxBodyBytes = 0 }, ""},
		{"maxBodyBytes negative", func(c *Config) { c.MaxBodyBytes = -1 }, ""},
		{"maxBodyBytes > 10 MiB", func(c *Config) { c.MaxBodyBytes = 10485761 }, ""},
		{"empty signatureHeader", func(c *Config) { c.SignatureHeader = "" }, ""},
		{"space in signatureHeader", func(c *Config) { c.SignatureHeader = "X-Webhook Signature" }, ""},
		{"colon in signatureHeader", func(c *Config) { c.SignatureHeader = "X-Webhook:Sig" }, ""},
		{"CRLF in signatureHeader", func(c *Config) { c.SignatureHeader = "X-Webhook-Sig\r\n" }, ""},
		{"signatureHeader Host forbidden", func(c *Config) { c.SignatureHeader = "Host" }, ""},
		{"signatureHeader Content-Length forbidden", func(c *Config) { c.SignatureHeader = "Content-Length" }, ""},
		{"signatureHeader Transfer-Encoding forbidden", func(c *Config) { c.SignatureHeader = "Transfer-Encoding" }, ""},
		{"signatureHeader Keep-Alive forbidden", func(c *Config) { c.SignatureHeader = "Keep-Alive" }, ""},
		{"signatureHeader Proxy-Connection forbidden", func(c *Config) { c.SignatureHeader = "Proxy-Connection" }, ""},
		{"signatureHeader Proxy-Authenticate forbidden", func(c *Config) { c.SignatureHeader = "Proxy-Authenticate" }, ""},
		{"empty verifiedHeader", func(c *Config) { c.VerifiedHeader = "" }, ""},
		{"space in verifiedHeader", func(c *Config) { c.VerifiedHeader = "X-Paymos Verified" }, ""},
		{"CRLF in verifiedHeader", func(c *Config) { c.VerifiedHeader = "X-Paymos-Verified\n" }, ""},
		{"verifiedHeader collides with signatureHeader", func(c *Config) { c.VerifiedHeader = "x-webhook-signature" }, ""},
		{"verifiedHeader Host forbidden", func(c *Config) { c.VerifiedHeader = "host" }, ""},
		{"verifiedHeader Content-Length forbidden", func(c *Config) { c.VerifiedHeader = "Content-Length" }, ""},
		{"verifiedHeader Transfer-Encoding forbidden", func(c *Config) { c.VerifiedHeader = "Transfer-Encoding" }, ""},
		{"verifiedHeader Keep-Alive forbidden", func(c *Config) { c.VerifiedHeader = "keep-alive" }, ""},
		{"verifiedHeader Proxy-Connection forbidden", func(c *Config) { c.VerifiedHeader = "proxy-connection" }, ""},
		{"verifiedHeader Proxy-Authenticate forbidden", func(c *Config) { c.VerifiedHeader = "proxy-authenticate" }, ""},
		{"verifiedHeader Authorization forbidden", func(c *Config) { c.VerifiedHeader = "Authorization" }, ""},
		{"verifiedHeader Cookie forbidden", func(c *Config) { c.VerifiedHeader = "Cookie" }, ""},
		{"timestampHeader invalid chars", func(c *Config) { c.TimestampHeader = "X-Ts:Bad" }, ""},
		{"timestampHeader collides with signatureHeader", func(c *Config) { c.TimestampHeader = "X-Webhook-Signature" }, ""},
		{"timestampHeader collides with verifiedHeader", func(c *Config) { c.TimestampHeader = "x-paymos-verified" }, ""},
		{"timestampHeader Authorization forbidden", func(c *Config) { c.TimestampHeader = "Authorization" }, ""},
		{"timestampHeader Cookie forbidden", func(c *Config) { c.TimestampHeader = "Cookie" }, ""},
		{"timestampHeader Host forbidden", func(c *Config) { c.TimestampHeader = "Host" }, ""},
		{"timestampHeader Keep-Alive forbidden", func(c *Config) { c.TimestampHeader = "Keep-Alive" }, ""},
		{"timestampHeader Proxy-Connection forbidden", func(c *Config) { c.TimestampHeader = "Proxy-Connection" }, ""},
		{"timestampHeader Proxy-Authenticate forbidden", func(c *Config) { c.TimestampHeader = "Proxy-Authenticate" }, ""},
		{"eventIdHeader collides with verifiedHeader", func(c *Config) { c.EventIDHeader = "X-Paymos-Verified" }, ""},
		{"eventIdHeader collides with timestampHeader", func(c *Config) {
			c.TimestampHeader = "X-Paymos-Verified-Timestamp"
			c.EventIDHeader = "x-paymos-verified-timestamp"
		}, ""},
		{"eventTypeHeader collides with eventIdHeader", func(c *Config) {
			c.EventIDHeader = "X-Paymos-Event-Id"
			c.EventTypeHeader = "x-paymos-event-id"
		}, ""},
		{"eventTypeHeader Authorization forbidden", func(c *Config) { c.EventTypeHeader = "Authorization" }, ""},
		{"empty allowedMethods", func(c *Config) { c.AllowedMethods = nil }, ""},
		{"empty method token", func(c *Config) { c.AllowedMethods = []string{""} }, ""},
		{"space in method token", func(c *Config) { c.AllowedMethods = []string{"POST "} }, ""},
		{"CRLF in method token", func(c *Config) { c.AllowedMethods = []string{"POST\r\n"} }, ""},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := validConfig()
			tc.mutate(cfg)
			h, err := New(context.Background(), noop, cfg, "test")
			if err == nil {
				t.Fatalf("expected New() to reject invalid config %q", tc.name)
			}
			if h != nil {
				t.Fatalf("expected nil http.Handler on error for %q, got %T", tc.name, h)
			}
			if tc.leak != "" && strings.Contains(err.Error(), tc.leak) {
				t.Fatalf("New() error leaked secret value %q: %v", tc.leak, err)
			}
		})
	}
}

func TestTraefikTestDataManifestConfig(t *testing.T) {
	raw, err := os.ReadFile(".traefik.yml")
	if err != nil {
		t.Fatalf("failed reading .traefik.yml: %v", err)
	}
	cfg := CreateConfig()
	inTestData := false
	for _, line := range strings.Split(string(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "testData:" {
			inTestData = true
			continue
		}
		if !inTestData || trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if !strings.HasPrefix(line, " ") && !strings.HasPrefix(line, "\t") {
			break
		}
		parts := strings.SplitN(trimmed, ":", 2)
		if len(parts) != 2 {
			continue
		}
		key := strings.TrimSpace(parts[0])
		val := strings.Trim(strings.TrimSpace(parts[1]), `"'`)
		switch key {
		case "secret":
			cfg.Secret = val
		case "maxTimestampSkewSeconds":
			v, parseErr := strconv.ParseInt(val, 10, 64)
			if parseErr != nil {
				t.Fatalf("invalid maxTimestampSkewSeconds in .traefik.yml: %v", parseErr)
			}
			cfg.MaxTimestampSkewSeconds = v
		case "maxBodyBytes":
			v, parseErr := strconv.ParseInt(val, 10, 64)
			if parseErr != nil {
				t.Fatalf("invalid maxBodyBytes in .traefik.yml: %v", parseErr)
			}
			cfg.MaxBodyBytes = v
		case "verifiedHeader":
			cfg.VerifiedHeader = val
		}
	}
	if cfg.Secret == "" {
		t.Fatal("failed to parse testData.secret from .traefik.yml")
	}

	next := http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		if req.Header.Get("X-Paymos-Verified") != "true" {
			t.Errorf("expected X-Paymos-Verified: true")
		}
		rw.WriteHeader(http.StatusOK)
	})

	handler, err := New(context.Background(), next, cfg, "paymosWebhook")
	if err != nil {
		t.Fatalf("New() failed on .traefik.yml testData config: %v", err)
	}

	// Unsigned request fails cleanly with 401.
	reqUnsigned := httptest.NewRequest(http.MethodPost, "/webhooks/paymos", strings.NewReader(`{}`))
	recUnsigned := httptest.NewRecorder()
	handler.ServeHTTP(recUnsigned, reqUnsigned)
	if recUnsigned.Code != http.StatusUnauthorized {
		t.Fatalf("unsigned status = %d, want 401", recUnsigned.Code)
	}

	// Live-timestamp signed request succeeds cleanly with 200.
	now := time.Now().Unix()
	body := []byte(`{"event_id":"evt_live_smoke","event_type":"invoice.paid"}`)
	sig := computeTestWebhookSig(cfg.Secret, now, body)
	reqSigned := httptest.NewRequest(http.MethodPost, "/webhooks/paymos", bytes.NewReader(body))
	reqSigned.Header.Set("X-Webhook-Signature", fmt.Sprintf("t=%d,v1=%s", now, sig))
	recSigned := httptest.NewRecorder()
	handler.ServeHTTP(recSigned, reqSigned)
	if recSigned.Code != http.StatusOK {
		t.Fatalf("signed status = %d, want 200", recSigned.Code)
	}
}

func TestSignRequestValidation(t *testing.T) {
	if _, err := SignRequest("wgt_public", "sk_test", "GET", "/v1/time", "", nil, 1700000000); err == nil {
		t.Fatal("expected wgt_ rejection")
	}
	if _, err := SignRequest("pk_test_key", "sk_test", "GET", "/v1/time", "?", nil, 1700000000); err == nil {
		t.Fatal("expected bare '?' query rejection")
	}
	if _, err := SignRequest("pk_test_key", "sk_test", "GET", "v1/time", "", nil, 1700000000); err == nil {
		t.Fatal("expected relative path rejection")
	}
	if _, err := SignRequest("pk_test_key", "sk_test", "GET", "/v1/time", "", nil, 0); err == nil {
		t.Fatal("expected zero timestamp rejection")
	}
	if _, err := SignRequest("pk_test_key:bad", "sk_test", "GET", "/v1/time", "", nil, 1700000000); err == nil {
		t.Fatal("expected colon in API key rejection")
	}
	if _, err := SignRequest("pk_test_key", "sk_test\n", "GET", "/v1/time", "", nil, 1700000000); err == nil {
		t.Fatal("expected newline in API secret rejection")
	}
	if _, err := SignRequest("pk_test_key", "sk_test", "BAD METHOD", "/v1/time", "", nil, 1700000000); err == nil {
		t.Fatal("expected invalid HTTP method rejection")
	}
	if ts, ok := VerifyWebhookHeader(conformanceWebhookHeader, []byte(conformanceWebhookBody), []string{conformanceWebhookSecret}, 1700000000, 0); ok || ts != 0 {
		t.Fatal("expected zero skew rejection in VerifyWebhookHeader")
	}
}

func TestConcurrentServeHTTP(t *testing.T) {
	cfg := CreateConfig()
	cfg.Secret = conformanceWebhookSecret
	cfg.PreviousSecret = "whsec_secondary_concurrent"
	cfg.MaxBodyBytes = 4096
	cfg.TimestampHeader = "X-Paymos-Verified-Timestamp"
	cfg.EventIDHeader = "X-Paymos-Event-Id"
	cfg.EventTypeHeader = "X-Paymos-Event-Type"

	next := http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		data, err := io.ReadAll(req.Body)
		if err != nil {
			t.Errorf("downstream read error: %v", err)
		}
		if req.Header.Get("X-Paymos-Verified") != "true" {
			t.Errorf("missing verified header")
		}
		rw.WriteHeader(http.StatusOK)
		_, _ = rw.Write(data)
	})
	mw := newTestMiddleware(t, cfg, next, conformanceWebhookTimestamp)

	const workers = 24
	const iterations = 40

	var wg sync.WaitGroup
	wg.Add(workers)
	for w := 0; w < workers; w++ {
		workerID := w
		go func() {
			defer wg.Done()
			for i := 0; i < iterations; i++ {
				switch (workerID + i) % 5 {
				case 0:
					// Valid primary secret
					req := httptest.NewRequest(http.MethodPost, "/webhooks", strings.NewReader(conformanceWebhookBody))
					req.Header.Set("X-Webhook-Signature", conformanceWebhookHeader)
					rec := httptest.NewRecorder()
					mw.ServeHTTP(rec, req)
					if rec.Code != http.StatusOK || rec.Body.String() != conformanceWebhookBody {
						t.Errorf("case 0 failed: code=%d", rec.Code)
					}
				case 1:
					// Valid secondary secret
					body := []byte(fmt.Sprintf(`{"event_id":"evt_%d_%d","event_type":"invoice.paid"}`, workerID, i))
					sig := computeTestWebhookSig("whsec_secondary_concurrent", conformanceWebhookTimestamp, body)
					req := httptest.NewRequest(http.MethodPost, "/webhooks", bytes.NewReader(body))
					req.Header.Set("X-Webhook-Signature", fmt.Sprintf("t=%d,v1=%s", conformanceWebhookTimestamp, sig))
					rec := httptest.NewRecorder()
					mw.ServeHTTP(rec, req)
					if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), body) {
						t.Errorf("case 1 failed: code=%d", rec.Code)
					}
				case 2:
					// Invalid signature with spoofed verified header
					req := httptest.NewRequest(http.MethodPost, "/webhooks", strings.NewReader(conformanceWebhookBody))
					req.Header.Set("X-Paymos-Verified", "true")
					req.Header.Set("X-Webhook-Signature", "t=1700000000,v1="+strings.Repeat("0", 64))
					rec := httptest.NewRecorder()
					mw.ServeHTTP(rec, req)
					if rec.Code != http.StatusUnauthorized {
						t.Errorf("case 2 failed: code=%d", rec.Code)
					}
				case 3:
					// Oversized body
					req := httptest.NewRequest(http.MethodPost, "/webhooks", bytes.NewReader(bytes.Repeat([]byte("a"), 4097)))
					rec := httptest.NewRecorder()
					mw.ServeHTTP(rec, req)
					if rec.Code != http.StatusRequestEntityTooLarge {
						t.Errorf("case 3 failed: code=%d", rec.Code)
					}
				case 4:
					// Disallowed method
					req := httptest.NewRequest(http.MethodGet, "/webhooks", nil)
					rec := httptest.NewRecorder()
					mw.ServeHTTP(rec, req)
					if rec.Code != http.StatusMethodNotAllowed {
						t.Errorf("case 4 failed: code=%d", rec.Code)
					}
				}
			}
		}()
	}
	wg.Wait()
}
