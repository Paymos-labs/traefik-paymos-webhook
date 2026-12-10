# Changelog

All notable changes to `traefik-paymos-webhook` will be documented in this file.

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
