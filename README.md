# Paymos Webhook Verifier — Traefik Middleware Plugin

Official zero-dependency, Yaegi-compatible [Traefik v2/v3](https://plugins.traefik.io) HTTP middleware plugin that verifies [Paymos](https://paymos.io) `X-Webhook-Signature` HMAC-SHA256 signatures and replay windows at the reverse-proxy edge before forwarding webhook deliveries to upstream services.

[Paymos](https://paymos.io) is a custodial crypto payment processor accepting 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`) and gold-backed `XAUT` across 13 mainnet deposit networks (`TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `NEAR`, `SUI`, `PLASMA`) and 11 withdrawal networks (`NEAR` and `Sui` are deposit-only), with invoicing in 45 fiat currencies or crypto. Standard incoming processing is 1.0% per settled incoming transfer (configurable 0–100% payer pass-through; reduced down to 0.3% on request for high-volume merchants); Paymos withdrawal commission is 0% (disclosed network fee only). See [Pricing](https://paymos.io/pricing) and [Supported Currencies & Networks](https://paymos.io/docs/supported-currencies).

## Security Properties

- **Zero third-party dependencies** — Go standard library only (`go 1.21`), compatible with Traefik's embedded Yaegi Go interpreter with no vendored packages.
- **Exact raw-byte HMAC-SHA256 verification** — computes `HMAC-SHA256(secret, "<t>.<rawBody>")` over the exact incoming request bytes without UTF-8 or JSON re-serialization, then restores `req.Body`, `req.ContentLength`, `Content-Length`, and `req.GetBody` (clearing `Transfer-Encoding`) for upstream handlers.
- **Strict canonical header parsing & constant-time rotation** — requires a single `X-Webhook-Signature` header (`t=<unix>,v1=<64-lower-hex>[,v1=...]`, rejecting duplicate headers and uppercase hex) and evaluates every configured secret (up to 16) against every parsed `v1=` digest (`1..8` per header) using `crypto/subtle.ConstantTimeCompare` without short-circuiting.
- **Bounded replay window** — enforces `abs(now - t) <= maxTimestampSkewSeconds` (default `300`, allowed range `1..86400`) with overflow-safe integer comparison.
- **Zero unauthenticated signature oracles** — missing header, duplicate headers, malformed syntax, uppercase or malformed hex, invalid or expired timestamp, excess `v1=` entries, and HMAC mismatch all return the exact byte-identical RFC 9457 `401 Unauthorized` response (`code: "invalid_signature"`).
- **Header spoofing & proxy smuggling defense** — unconditionally strips incoming client-supplied `verifiedHeader`, `timestampHeader`, `eventIdHeader`, and `eventTypeHeader` from headers and HTTP trailers on every code path, scrubs hop-by-hop `Connection` tokens targeting those headers, clears `req.Trailer` and `Trailer` once buffered, and sets verified headers only after valid HMAC verification.
- **Bounded memory usage** — enforces `maxBodyBytes` (default `1048576` / 1 MiB, maximum `10485760` / 10 MiB) via `io.LimitReader` and maps upstream `http.MaxBytesError` to RFC 9457 `413 Payload Too Large` without leaking internal I/O errors.
- **Fail-closed startup validation** — rejects empty or whitespace-padded secrets, bare `whsec_` / `whsec_live_` / `whsec_test_` prefixes, control characters, accidentally configured Paymos API keys, API secrets, or widget tokens (`pk_live_*`, `pk_test_*`, `rk_live_*`, `rk_test_*`, `sk_live_*`, `sk_test_*`, `wgt_*`), unsafe or colliding header names, out-of-range limits, and invalid HTTP methods in `New()`.

## Installation

### 1. Static Traefik Configuration (`traefik.yml`)

```yaml
experimental:
  plugins:
    paymosWebhook:
      moduleName: github.com/Paymos-labs/traefik-paymos-webhook
      version: v1.1.0
```

### 2. Dynamic Middleware Configuration

#### Single signing secret

```yaml
http:
  routers:
    paymos-webhooks:
      rule: "Host(`hooks.example.com`) && PathPrefix(`/webhooks/paymos`)"
      entryPoints:
        - websecure
      middlewares:
        - paymos-verify
      service: billing-app
      tls: {}

  middlewares:
    paymos-verify:
      plugin:
        paymosWebhook:
          secret: "whsec_replace_with_your_webhook_secret"
          maxTimestampSkewSeconds: 300
          maxBodyBytes: 1048576
          verifiedHeader: "X-Paymos-Verified"
          timestampHeader: "X-Paymos-Verified-Timestamp"
          eventIdHeader: "X-Paymos-Event-Id"
          eventTypeHeader: "X-Paymos-Event-Type"
```

#### Zero-downtime secret rotation (active + previous secret)

During Paymos webhook secret rotation, Paymos delivers dual `v1=` signatures in `X-Webhook-Signature` (see the [Webhook Verification Guide](https://paymos.io/docs/webhooks/verify)). Configure `secret` alongside `previousSecret` (or list multiple secrets under `secrets`) until rotation finishes:

```yaml
http:
  middlewares:
    paymos-verify:
      plugin:
        paymosWebhook:
          secret: "whsec_new_active_secret"
          previousSecret: "whsec_previous_rotating_secret"
          maxTimestampSkewSeconds: 300
          maxBodyBytes: 1048576
```

You can also supply up to 16 secrets in `secrets`:

```yaml
http:
  middlewares:
    paymos-verify:
      plugin:
        paymosWebhook:
          secrets:
            - "whsec_new_active_secret"
            - "whsec_previous_rotating_secret"
          maxTimestampSkewSeconds: 300
          maxBodyBytes: 1048576
```

### 3. Docker Compose Labels Example

```yaml
services:
  billing-app:
    image: ghcr.io/example/billing-app:latest
    labels:
      - "traefik.enable=true"
      - "traefik.http.routers.paymos-webhooks.rule=Host(`hooks.example.com`) && Path(`/webhooks/paymos`)"
      - "traefik.http.routers.paymos-webhooks.entrypoints=websecure"
      - "traefik.http.routers.paymos-webhooks.middlewares=paymos-verify@docker"
      - "traefik.http.middlewares.paymos-verify.plugin.paymosWebhook.secret=${PAYMOS_WEBHOOK_SECRET}"
      - "traefik.http.middlewares.paymos-verify.plugin.paymosWebhook.maxTimestampSkewSeconds=300"
      - "traefik.http.middlewares.paymos-verify.plugin.paymosWebhook.maxBodyBytes=1048576"
      - "traefik.http.middlewares.paymos-verify.plugin.paymosWebhook.verifiedHeader=X-Paymos-Verified"
      - "traefik.http.middlewares.paymos-verify.plugin.paymosWebhook.timestampHeader=X-Paymos-Verified-Timestamp"
      - "traefik.http.middlewares.paymos-verify.plugin.paymosWebhook.eventIdHeader=X-Paymos-Event-Id"
      - "traefik.http.middlewares.paymos-verify.plugin.paymosWebhook.eventTypeHeader=X-Paymos-Event-Type"
```

## Configuration Reference

| Option | Type | Default | Description |
| --- | --- | --- | --- |
| `secret` | `string` | `""` | Primary Paymos webhook signing secret. At least one secret must be configured across `secret`, `previousSecret`, and `secrets`. |
| `previousSecret` | `string` | `""` | Optional rotating signing secret accepted alongside `secret` during zero-downtime secret rotation. |
| `secrets` | `[]string` | `nil` | Optional list of active and rotating signing secrets (up to 16 total; combined and deduplicated with `secret` and `previousSecret`). |
| `signatureHeader` | `string` | `"X-Webhook-Signature"` | Incoming header carrying `t=<unix>,v1=<64-lower-hex>[,v1=<64-lower-hex>]`. |
| `maxTimestampSkewSeconds` | `int64` | `300` | Maximum absolute difference in seconds between middleware clock and `t=`. Allowed range: `1..86400`. |
| `maxBodyBytes` | `int64` | `1048576` | Maximum request body size in bytes buffered for verification. Allowed range: `1..10485760` (10 MiB). |
| `allowedMethods` | `[]string` | `["POST"]` | Accepted HTTP methods. Other methods receive RFC 9457 `405 Method Not Allowed` with an `Allow` header. |
| `verifiedHeader` | `string` | `"X-Paymos-Verified"` | Header stripped on every incoming request and set to `"true"` only after valid HMAC verification. |
| `timestampHeader` | `string` | `""` | Optional header stripped on every incoming request and set to the verified Unix timestamp string after verification succeeds (e.g., `"X-Paymos-Verified-Timestamp"`). Disabled when empty. |
| `eventIdHeader` | `string` | `""` | Optional header stripped on every incoming request and set to the verified JSON object's top-level `event_id` string when valid printable ASCII (`<= 128` bytes, e.g., `"X-Paymos-Event-Id"`). Disabled when empty. |
| `eventTypeHeader` | `string` | `""` | Optional header stripped on every incoming request and set to the verified JSON object's top-level `event_type` string when valid printable ASCII (`<= 128` bytes, e.g., `"X-Paymos-Event-Type"`). Disabled when empty. |

## Forwarded Headers

Every configured output header is unconditionally stripped from incoming request headers, HTTP trailers, and `Connection` hop-by-hop tokens before verification runs:

| Config Field | Example Header | Value Set After Verification |
| --- | --- | --- |
| `verifiedHeader` | `X-Paymos-Verified` | `"true"` |
| `timestampHeader` | `X-Paymos-Verified-Timestamp` | Verified Unix epoch seconds from `t=` (e.g., `"1700000000"`) |
| `eventIdHeader` | `X-Paymos-Event-Id` | Top-level JSON `event_id` string if printable ASCII `<= 128` bytes (e.g., `"evt_123"`) |
| `eventTypeHeader` | `X-Paymos-Event-Type` | Top-level JSON `event_type` string if printable ASCII `<= 128` bytes (e.g., `"invoice.paid"`) |

## HTTP Behavior & RFC 9457 Errors

All rejected requests return `Content-Type: application/problem+json; charset=utf-8`, `X-Content-Type-Options: nosniff`, and `Cache-Control: no-store`. See [Paymos Error Codes](https://paymos.io/docs/errors/codes).

| Status | `code` | Trigger |
| --- | --- | --- |
| `401` | `invalid_signature` | Missing/duplicate signature header, malformed syntax, uppercase/invalid `v1=` hex, invalid/expired/future timestamp, `>8` `v1=` entries, or HMAC mismatch (exact byte-identical response). |
| `405` | `method_not_allowed` | Request method is not in `allowedMethods` (includes `Allow` response header). |
| `413` | `payload_too_large` | Request body exceeds `maxBodyBytes` (or a preceding `http.MaxBytesReader` limit). |
| `400` | `invalid_request_body` | Unreadable or truncated request body stream (static message; raw I/O errors are never exposed). |
| `500` | `misconfigured_middleware` | Middleware `ServeHTTP` invoked directly without initialization via `New()`. |

Example `401` response body:

```json
{"type":"https://paymos.io/docs/errors/codes#invalid_signature","title":"Invalid webhook signature","status":401,"detail":"The X-Webhook-Signature header is missing or invalid.","code":"invalid_signature"}
```

## Canonical Merchant API Request Signing Helper

The package also exports `CanonicalQuery`, `SignRequest`, and `VerifyWebhookHeader` for Go services calling the single canonical Paymos Merchant API host (`https://api.paymos.io` for both Production `pk_live_*`/`rk_live_*` and Sandbox `pk_test_*`/`rk_test_*`) using canonical `Authorization: HMAC-SHA256 {api_key}:{base64}` and `X-Request-Timestamp` headers. See the [Sandbox Testing Guide](https://paymos.io/docs/testing) to test end-to-end deliveries safely without moving mainnet funds.

## Upstream Best Practices

- Ensure upstream services are reachable only through Traefik before trusting `X-Paymos-Verified: true`.
- Deduplicate deliveries using `event_id` and key fulfillment or ledger updates on the Paymos business resource ID (`invoice_id` or Payment Channel deposit `id`) inside an atomic database transaction.

## Documentation & Links

- [Paymos](https://paymos.io)
- [API Overview](https://paymos.io/docs/overview)
- [Webhook Verification Guide](https://paymos.io/docs/webhooks/verify)
- [Webhook Events](https://paymos.io/docs/webhooks)
- [Supported Currencies & Networks](https://paymos.io/docs/supported-currencies)
- [Sandbox Testing](https://paymos.io/docs/testing)
- [Server SDKs](https://paymos.io/docs/server-sdks)
- [Error Codes](https://paymos.io/docs/errors/codes)
- [Pricing](https://paymos.io/pricing)
- [Privacy Policy](https://paymos.io/privacy)
- Support: `support@paymos.io` · Security: `security@paymos.io`

## License

MIT — Copyright (c) 2026 Paymos Labs. See [LICENSE](LICENSE).
