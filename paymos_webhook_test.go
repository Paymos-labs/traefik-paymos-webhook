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
	"net/http"
	"net/http/httptest"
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
			name:   "single v1 uppercase hex",
			header: fmt.Sprintf("t=%d,v1=%s", conformanceWebhookTimestamp, strings.ToUpper(conformanceWebhookSig)),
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
				rw.WriteHeader(http.StatusNoContent)
			})

			cfg := CreateConfig()
			cfg.Secret = conformanceWebhookSecret
			cfg.TimestampHeader = "X-Paymos-Verified-Timestamp"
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
		})
	}
}

func TestConformanceTonWebhookVectors(t *testing.T) {
	// Pinned canonical TON webhook vectors from Paymos SDK conformance contract.
	vectors := []struct {
		name    string
		header  string
		rawBody string
	}{
		{
			name:    "invoice_raw",
			header:  "t=1700000000,v1=a4fa25190387f446a419bb30ab7e77845a420ca711044b55c4e2cc9cb0face4c",
			rawBody: `{"event_id":"evt_invoice_raw","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{"network":"TON","currency":"USDT","address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","contract_address":"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe","expected":"10.50"}}}`,
		},
		{
			name:    "withdrawal_raw",
			header:  "t=1700000000,v1=d2ddcc287aa77e0270f4a75af04e9f4008306ad8bb6f57803e6dc706875eac26",
			rawBody: `{"event_id":"evt_withdrawal_raw","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_1","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"}}`,
		},
		{
			name:    "refund_raw",
			header:  "t=1700000000,v1=624a1fe24a1af4dbc4937b739dd56e858f38f9077b1424ada3ddcef8e77bf649",
			rawBody: `{"event_id":"evt_refund_raw","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_2","invoice_id":"inv_1","mode":"overpayment","external_order_id":"refund-order-1","status":"completed","is_final":true,"is_test":false,"amount":"10.50","currency":"USDT","network":"TON","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","first_sender":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","created_at":1700000000,"completed_at":1700000000}}`,
		},
		{
			name:    "channel_deposit_raw",
			header:  "t=1700000000,v1=65304a7b178cf3585bd4dbf8896e7819539aa23a66b566f12142cc0f601e304b",
			rawBody: `{"event_id":"evt_channel_deposit_raw","event_type":"payment_channel.deposit.confirmed","version":1,"occurred_at":1700000000,"data":{"id":"pcd_1","status":"confirmed","is_test":false,"network":"TON","currency":"USDT","gross":"10.50","contract_address":"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe","source_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"}}`,
		},
		{
			name:    "invoice_friendly",
			header:  "t=1700000000,v1=443f23a357da0190dbe80a62a3543cbe31d901d94a56fbb02164b9670755b4e3",
			rawBody: `{"event_id":"evt_invoice_friendly","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{"network":"TON","currency":"USDT","address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","contract_address":"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs","expected":"10.50"}}}`,
		},
		{
			name:    "withdrawal_friendly",
			header:  "t=1700000000,v1=db8ec30417aa24b9f9a1fef4029d6ee9783b9c4d51fa910552f3f69f3e85f76e",
			rawBody: `{"event_id":"evt_withdrawal_friendly","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_1","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}`,
		},
		{
			name:    "refund_friendly",
			header:  "t=1700000000,v1=12091805f2b1ef4272463081317ebe8397d0f435f7cc614b28f621dd76af3a1b",
			rawBody: `{"event_id":"evt_refund_friendly","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_2","invoice_id":"inv_1","mode":"overpayment","external_order_id":"refund-order-1","status":"completed","is_final":true,"is_test":false,"amount":"10.50","currency":"USDT","network":"TON","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","first_sender":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","created_at":1700000000,"completed_at":1700000000,"type":"refund","project_id":"prj_1"}}`,
		},
		{
			name:    "channel_deposit_friendly",
			header:  "t=1700000000,v1=71d49447016c1f340b666a1b9098d8389347898e1bbf0eb43dda2b72ae0908c3",
			rawBody: `{"event_id":"evt_channel_deposit_friendly","event_type":"payment_channel.deposit.confirmed","version":1,"occurred_at":1700000000,"data":{"id":"pcd_1","status":"confirmed","is_test":false,"network":"TON","currency":"USDT","gross":"10.50","contract_address":"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs","source_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}`,
		},
		{
			name:    "invoice_v1",
			header:  "t=1700000000,v1=5c3feef93b8332f1d0bb4b66f5bfca34e9d45d6a798ecf195877c3eeefe71196",
			rawBody: `{"event_id":"evt_invoice_v1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{"network":"TON","currency":"USDT","address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","contract_address":"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe","expected":"10.50"}}}`,
		},
		{
			name:    "withdrawal_v1",
			header:  "t=1700000000,v1=fdbbc099095180b35f8939c8021bf73158cb3d2c99cf478b89ce7fd860447c63",
			rawBody: `{"event_id":"evt_withdrawal_v1","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_1","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"}}`,
		},
		{
			name:    "refund_v1",
			header:  "t=1700000000,v1=64ea37ea6428a281e13bc1edb5965f9b826f7fdbce04e859548cbf0f5989dbba",
			rawBody: `{"event_id":"evt_refund_v1","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_2","invoice_id":"inv_1","type":"refund","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","first_sender":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"}}`,
		},
		{
			name:    "channel_deposit_v1",
			header:  "t=1700000000,v1=26171784044cbce51177d844f98bd4dff1ccb33f7ea9be273ee5a266eb396557",
			rawBody: `{"event_id":"evt_channel_deposit_v1","event_type":"payment_channel.deposit.confirmed","version":1,"occurred_at":1700000000,"data":{"id":"pcd_1","status":"confirmed","is_test":false,"network":"TON","currency":"USDT","gross":"10.50","contract_address":"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe","source_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"}}`,
		},
		{
			name:    "invoice_v2",
			header:  "t=1700000000,v1=b8aab224da702b154a069dd39a1c0ffa2bc3b5670436f577fe46e7a7d57e7bea",
			rawBody: `{"event_id":"evt_invoice_v2","event_type":"invoice.paid","version":2,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{"network":"TON","currency":"USDT","address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","contract_address":"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs","expected":"10.50"}}}`,
		},
		{
			name:    "withdrawal_v2",
			header:  "t=1700000000,v1=188597aa50246e9c4906d31728643cc9c539c1e4bdec083cd0a312a305882fc5",
			rawBody: `{"event_id":"evt_withdrawal_v2","event_type":"withdrawal.completed","version":2,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_1","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}`,
		},
		{
			name:    "refund_v2",
			header:  "t=1700000000,v1=7a9ebb281ce92c8e2e3860f5111ba39400ca62b7ca1433d83d541381c1508276",
			rawBody: `{"event_id":"evt_refund_v2","event_type":"withdrawal.completed","version":2,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_2","invoice_id":"inv_1","type":"refund","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","first_sender":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}`,
		},
		{
			name:    "channel_deposit_v2",
			header:  "t=1700000000,v1=97136e2e98719857858cae4a2db9cdc3a4592b8fd45d0b064f81192ecc1d732f",
			rawBody: `{"event_id":"evt_channel_deposit_v2","event_type":"payment_channel.deposit.confirmed","version":2,"occurred_at":1700000000,"data":{"id":"pcd_1","status":"confirmed","is_test":false,"network":"TON","currency":"USDT","gross":"10.50","contract_address":"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs","source_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}`,
		},
	}

	cfg := CreateConfig()
	cfg.Secret = "whsec_sdk_fixture"
	next := http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		rw.WriteHeader(http.StatusOK)
	})
	mw := newTestMiddleware(t, cfg, next, 1700000000)

	for _, vec := range vectors {
		t.Run(vec.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/webhooks/paymos", strings.NewReader(vec.rawBody))
			req.Header.Set("X-Webhook-Signature", vec.header)
			rec := httptest.NewRecorder()
			mw.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("vector %s failed: status = %d, body = %s", vec.name, rec.Code, rec.Body.String())
			}
		})
	}
}

func TestSecretRotationMultipleSecrets(t *testing.T) {
	cfg := CreateConfig()
	cfg.Secret = "whsec_primary_active"
	cfg.Secrets = []string{"whsec_primary_active", "whsec_previous_rotating", "opaque-secret-value"}

	next := http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		rw.WriteHeader(http.StatusOK)
	})
	mw := newTestMiddleware(t, cfg, next, conformanceWebhookTimestamp)
	if len(mw.secrets) != 3 {
		t.Fatalf("expected 3 deduplicated secrets, got %d", len(mw.secrets))
	}

	body := []byte(`{"event_id":"evt_rot","event_type":"invoice.paid"}`)

	for _, secret := range []string{"whsec_primary_active", "whsec_previous_rotating", "opaque-secret-value"} {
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

func TestTimestampReplayWindowBoundaries(t *testing.T) {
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
}

func TestBodyPreservationBinaryEmptyAndGetBody(t *testing.T) {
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
				gotFirst  []byte
				gotSecond []byte
				gotLen    int64
				gotTE     []string
			)
			next := http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
				var err error
				gotFirst, err = io.ReadAll(req.Body)
				if err != nil {
					t.Errorf("reading req.Body failed: %v", err)
				}
				gotLen = req.ContentLength
				gotTE = req.TransferEncoding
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
			if len(gotTE) != 0 {
				t.Fatalf("TransferEncoding = %v, want empty", gotTE)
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
	t.Run("spoofed verified headers stripped on invalid signature", func(t *testing.T) {
		cfg := CreateConfig()
		cfg.Secret = conformanceWebhookSecret
		cfg.TimestampHeader = "X-Paymos-Verified-Timestamp"

		next := http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
			t.Error("next handler must not run on invalid signature")
			rw.WriteHeader(http.StatusOK)
		})
		mw := newTestMiddleware(t, cfg, next, conformanceWebhookTimestamp)

		req := httptest.NewRequest(http.MethodPost, "/webhooks", strings.NewReader(conformanceWebhookBody))
		req.Header.Set("X-Paymos-Verified", "true")
		req.Header["x-paymos-verified"] = []string{"true"}
		req.Header.Set("X-Paymos-Verified-Timestamp", "9999999999")
		rec := httptest.NewRecorder()

		mw.ServeHTTP(rec, req)

		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("status = %d, want 401", rec.Code)
		}
		if len(headerValuesCaseInsensitive(req.Header, "X-Paymos-Verified")) != 0 {
			t.Fatalf("spoofed X-Paymos-Verified header was not stripped: %v", req.Header)
		}
		if len(headerValuesCaseInsensitive(req.Header, "X-Paymos-Verified-Timestamp")) != 0 {
			t.Fatalf("spoofed timestamp header was not stripped: %v", req.Header)
		}
	})

	t.Run("spoofed verified headers stripped on 405 method rejection", func(t *testing.T) {
		cfg := CreateConfig()
		cfg.Secret = conformanceWebhookSecret
		mw := newTestMiddleware(t, cfg, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}), conformanceWebhookTimestamp)

		req := httptest.NewRequest(http.MethodGet, "/webhooks", nil)
		req.Header["x-paymos-verified"] = []string{"true"}
		rec := httptest.NewRecorder()
		mw.ServeHTTP(rec, req)

		if rec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("status = %d, want 405", rec.Code)
		}
		if len(headerValuesCaseInsensitive(req.Header, "X-Paymos-Verified")) != 0 {
			t.Fatal("spoofed verified header was not stripped before method check")
		}
	})

	t.Run("spoofed verified headers overwritten after valid signature", func(t *testing.T) {
		var gotVerified, gotTs string
		next := http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
			gotVerified = req.Header.Get("X-Paymos-Verified")
			gotTs = req.Header.Get("X-Paymos-Verified-Timestamp")
			rw.WriteHeader(http.StatusOK)
		})

		cfg := CreateConfig()
		cfg.Secret = conformanceWebhookSecret
		cfg.TimestampHeader = "X-Paymos-Verified-Timestamp"
		mw := newTestMiddleware(t, cfg, next, conformanceWebhookTimestamp)

		req := httptest.NewRequest(http.MethodPost, "/webhooks", strings.NewReader(conformanceWebhookBody))
		req.Header.Set("X-Paymos-Verified", "evil")
		req.Header.Set("X-Paymos-Verified-Timestamp", "9999999999")
		req.Header.Set("X-Webhook-Signature", conformanceWebhookHeader)
		rec := httptest.NewRecorder()

		mw.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rec.Code)
		}
		if gotVerified != "true" {
			t.Fatalf("X-Paymos-Verified = %q, want %q", gotVerified, "true")
		}
		if gotTs != "1700000000" {
			t.Fatalf("X-Paymos-Verified-Timestamp = %q, want %q", gotTs, "1700000000")
		}
	})

	t.Run("default empty TimestampHeader adds no timestamp header", func(t *testing.T) {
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
		if gotHeaders.Get("X-Paymos-Verified-Timestamp") != "" {
			t.Fatal("unexpected timestamp header set when TimestampHeader is empty")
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

	t.Run("Connection header tokens targeting verified and timestamp headers are scrubbed while preserving keep-alive", func(t *testing.T) {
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
		mw := newTestMiddleware(t, cfg, next, conformanceWebhookTimestamp)

		req := httptest.NewRequest(http.MethodPost, "/webhooks", strings.NewReader(conformanceWebhookBody))
		req.Header.Set("X-Webhook-Signature", conformanceWebhookHeader)
		req.Header.Set("Connection", "keep-alive, X-Paymos-Verified, x-paymos-verified-timestamp")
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

	t.Run("Connection header removed completely when only verified header tokens present", func(t *testing.T) {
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

func TestBodySizeLimitsAndReadErrors(t *testing.T) {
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
		{"empty secrets", func(c *Config) { c.Secret = ""; c.Secrets = nil }, ""},
		{"whitespace-only secret", func(c *Config) { c.Secret = "   " }, ""},
		{"leading space secret", func(c *Config) { c.Secret = " whsec_abc123" }, "whsec_abc123"},
		{"trailing space secret", func(c *Config) { c.Secret = "whsec_abc123 " }, "whsec_abc123"},
		{"newline in secret", func(c *Config) { c.Secret = "whsec_abc\n123" }, "whsec_abc"},
		{"carriage return in secret", func(c *Config) { c.Secret = "whsec_abc\r123" }, "whsec_abc"},
		{"NUL in secret", func(c *Config) { c.Secret = "whsec_abc\x00123" }, "whsec_abc"},
		{"DEL in secret", func(c *Config) { c.Secret = "whsec_abc\x7f123" }, "whsec_abc"},
		{"C1 control in secret", func(c *Config) { c.Secret = "whsec_abc\u0085123" }, "whsec_abc"},
		{"invalid UTF-8 in secret", func(c *Config) { c.Secret = "whsec_\xff\xfe" }, "whsec_"},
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
	cfg := CreateConfig()
	cfg.Secret = "whsec_test_example_secret"
	cfg.MaxTimestampSkewSeconds = 300
	cfg.MaxBodyBytes = 1048576
	cfg.VerifiedHeader = "X-Paymos-Verified"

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

func TestConcurrentServeHTTP(t *testing.T) {
	cfg := CreateConfig()
	cfg.Secret = conformanceWebhookSecret
	cfg.Secrets = []string{"whsec_secondary_concurrent"}
	cfg.MaxBodyBytes = 4096
	cfg.TimestampHeader = "X-Paymos-Verified-Timestamp"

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
					body := []byte(fmt.Sprintf(`{"worker":%d,"iter":%d}`, workerID, i))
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
