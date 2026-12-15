# Changelog

All notable changes to `traefik-paymos-webhook` will be documented in this file.

## [1.1.0] - 2026-12-15

### Added
- Ergonomic `previousSecret` config field for zero-downtime dual-secret rotation alongside `secret` and `secrets`.
- Optional `eventIdHeader` and `eventTypeHeader` config fields (unconditionally stripped on every incoming request, trailer, and `Connection` hop-by-hop token; populated only after valid HMAC verification from safe printable ASCII JSON fields `<= 128` bytes).
- Exported zero-dependency canonical Paymos Merchant API request-signing helpers (`CanonicalAPIBaseURL`, `RequestTimestampHeader`, `CanonicalQuery`, `SignRequest`, `VerifyWebhookHeader`) in `signing.go`.
- Full 20/20 Paymos conformance contract coverage pinned against `testdata/contract.json` (`post_signing`, `post_empty_body_signing`, `get_query_signing`, dual-`v1` webhook, and all 16 TON v1/v2 webhook vectors).
- `SECURITY.md` disclosure policy and expanded canonical Paymos documentation links in `README.md`.

### Hardened
- Enforced strict lowercase 64-character hex on `v1=` signatures in `X-Webhook-Signature` (rejecting uppercase hex with byte-identical `401 invalid_signature`).
- Rejected Paymos widget tokens (`wgt_*`) in webhook signing secret validation.
- Mapped preceding `http.MaxBytesReader` errors (`*http.MaxBytesError`) to RFC 9457 `413 payload_too_large`.
- Added fail-closed RFC 9457 `500 misconfigured_middleware` guard when `ServeHTTP` is called on an uninitialized or out-of-bounds handler.
- Cleared incoming `Transfer-Encoding` header and set canonical `Content-Length` header when restoring buffered request bodies for upstream handlers.
- Lowered `go.mod` minimum toolchain directive to `go 1.21` (zero external dependencies) and expanded CI matrix to Go `1.22`, `1.23`, and `1.24` plus dedicated Yaegi verification.

## [1.0.0] - 2026-12-10

### Added
- Zero-dependency, Yaegi-compatible Traefik HTTP middleware (`github.com/Paymos-labs/traefik-paymos-webhook`) verifying Paymos `X-Webhook-Signature` HMAC-SHA256 signatures at the edge.
- Dual-`v1` signature parsing and multi-secret rotation (`secret` + `secrets`) using non-short-circuiting `crypto/subtle.ConstantTimeCompare`.
- Overflow-safe replay window enforcement (`maxTimestampSkewSeconds`, default `300`, range `1..86400`).
- Bounded raw request body reading (`maxBodyBytes`, default `1 MiB`, max `10 MiB`) with byte-exact `req.Body`, `req.ContentLength`, and `req.GetBody` restoration for upstream services.
- Header spoofing, HTTP trailer smuggling, and `Connection` hop-by-hop stripping defenses: strips incoming `verifiedHeader` (`X-Paymos-Verified`) and optional `timestampHeader`, scrubs matching tokens from `Connection`, and clears `req.Trailer` and `Trailer` once the body is buffered.
- Byte-identical RFC 9457 ProblemDetails `401 invalid_signature` responses eliminating unauthenticated failure oracles, plus RFC 9457 `405`, `413`, and `400` responses.
- Fail-closed startup config validation in `New()` (including bare `whsec_` / `whsec_live_` / `whsec_test_` prefixes, Paymos `pk_live_*`/`pk_test_*`/`rk_live_*`/`rk_test_*`/`sk_live_*`/`sk_test_*` keys/secrets, and reserved HTTP framing/hop-by-hop header collisions).
- Comprehensive unit, conformance vector, security, and race-detector test suite plus GitHub Actions CI with Yaegi `v0.16.3` and `.traefik.yml` `mapstructure` decode verification.
