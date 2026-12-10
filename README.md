# Traefik Paymos Webhook Middleware

Zero-dependency, Yaegi-compatible [Traefik](https://plugins.traefik.io) HTTP middleware that verifies [Paymos](https://paymos.io) `X-Webhook-Signature` HMAC-SHA256 signatures and replay windows at the reverse-proxy edge before forwarding webhook requests to upstream services.

[Paymos](https://paymos.io) is a custodial crypto payment processor accepting 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`) and 1 gold-backed asset (`XAUT`) across 13 mainnet deposit networks and 11 withdrawal networks (`NEAR` and `Sui` are deposit-only), with invoicing in 45 fiat currencies or crypto.

## Security Properties

- **Zero external dependencies** — Go standard library only (`go 1.22`), compatible with Traefik's embedded Yaegi interpreter without vendored packages.
- **Exact raw-byte HMAC-SHA256 verification** — computes `HMAC-SHA256(secret, "<t>.<rawBody>")` over exact request body bytes without UTF-8 or JSON re-serialization, then restores `req.Body`, `req.ContentLength`, and `req.GetBody` for upstream handlers.
- **Constant-time dual-`v1` and multi-secret rotation** — evaluates every configured secret against every parsed `v1=` digest (`1..8` per header) using `crypto/subtle.ConstantTimeCompare` without short-circuiting.
- **Bounded replay window** — enforces `abs(now - t) <= maxTimestampSkewSeconds` (default `300`, allowed range `1..86400`) using overflow-safe integer comparison.
- **Zero unauthenticated signature oracles** — missing header, duplicate headers, malformed syntax, invalid timestamp, skew violation, excessive `v1=` entries, and HMAC mismatch all return the exact byte-identical RFC 9457 `401 Unauthorized` response (`code: "invalid_signature"`).
- **Header spoofing & proxy smuggling protection** — unconditionally strips any incoming client-supplied `verifiedHeader` (and `timestampHeader` when configured) from headers and HTTP trailers before method, body, or signature checks, scrubs hop-by-hop `Connection` tokens targeting those headers, clears `req.Trailer` / `Trailer` once the body is buffered, and sets `verifiedHeader: true` only after valid HMAC verification.
- **Bounded memory usage** — enforces `maxBodyBytes` (default `1048576` / 1 MiB, maximum `10485760` / 10 MiB) via `io.LimitReader` and returns RFC 9457 `413 Payload Too Large` without leaking internal I/O errors.
- **Fail-closed startup validation** — rejects empty or whitespace-padded secrets, bare `whsec_` / `whsec_live_` / `whsec_test_` prefixes, control characters, accidentally configured Paymos API keys or API secrets (`pk_live_*`/`pk_test_*`, `rk_live_*`/`rk_test_*`, `sk_live_*`/`sk_test_*`), unsafe or colliding header names, out-of-range limits, and invalid HTTP methods in `New()`.

## Installation

### 1. Static Traefik Configuration (`traefik.yml`)

```yaml
experimental:
  plugins:
    paymosWebhook:
      moduleName: github.com/Paymos-labs/traefik-paymos-webhook
      version: v1.0.0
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
```

#### Zero-downtime secret rotation (active + previous secret)

During Paymos webhook secret rotation, Paymos delivers dual `v1=` entries in `X-Webhook-Signature`. Configure both secrets under `secrets` (or combine `secret` and `secrets`) until rotation completes:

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
```

## Configuration Reference

| Option | Type | Default | Description |
| --- | --- | --- | --- |
| `secret` | `string` | `""` | Single Paymos webhook signing secret. At least one secret must be provided across `secret` and `secrets`. |
| `secrets` | `[]string` | `nil` | Optional list of active and rotating webhook signing secrets (up to 16 total; combined and deduplicated with `secret`). |
| `signatureHeader` | `string` | `"X-Webhook-Signature"` | Incoming header carrying `t=<unix>,v1=<64-hex>[,v1=<64-hex>]`. |
| `maxTimestampSkewSeconds` | `int64` | `300` | Maximum absolute difference in seconds between middleware time and `t=`. Allowed range: `1..86400`. |
| `maxBodyBytes` | `int64` | `1048576` | Maximum request body size in bytes read for verification. Allowed range: `1..10485760` (10 MiB). |
| `allowedMethods` | `[]string` | `["POST"]` | Allowed HTTP methods. Other methods receive `405 Method Not Allowed` with an `Allow` header. |
| `verifiedHeader` | `string` | `"X-Paymos-Verified"` | Header stripped on every incoming request and set to `"true"` after valid verification. Must not collide with `signatureHeader` or reserved HTTP headers. |
| `timestampHeader` | `string` | `""` | Optional header stripped on every incoming request and set to the verified Unix timestamp string after valid verification. Disabled when empty. |

## HTTP Behavior & RFC 9457 Errors

All rejected requests return `Content-Type: application/problem+json; charset=utf-8`, `X-Content-Type-Options: nosniff`, and `Cache-Control: no-store`.

| Status | `code` | Trigger |
| --- | --- | --- |
| `401` | `invalid_signature` | Missing/duplicate signature header, malformed header syntax, invalid/expired/future timestamp, >8 `v1=` entries, or HMAC mismatch (exact byte-identical response for all cases). |
| `405` | `method_not_allowed` | Request method is not in `allowedMethods` (includes `Allow` response header). |
| `413` | `payload_too_large` | Request body exceeds `maxBodyBytes`. |
| `400` | `invalid_request_body` | Unreadable or truncated request body stream (static message; raw I/O errors are never exposed). |

Example `401` response body:

```json
{"type":"https://paymos.io/docs/errors/codes#invalid_signature","title":"Invalid webhook signature","status":401,"detail":"The X-Webhook-Signature header is missing or invalid.","code":"invalid_signature"}
```

## Upstream Best Practices

- Verify that upstream services are reachable only through Traefik before trusting `X-Paymos-Verified: true`.
- Treat `event_id` as a delivery identifier for deduplication, and key order fulfillment or account crediting on the Paymos business identity (`invoice_id` or Payment Channel deposit `id`) inside an atomic database transaction.
- For full event schemas and delivery guarantees, see the Paymos documentation below.

## Documentation & Support

- Paymos Overview: https://paymos.io/docs/overview
- Paymos Webhooks Guide: https://paymos.io/docs/webhooks
- Paymos Server SDKs: https://paymos.io/docs/server-sdks
- Paymos Error Codes: https://paymos.io/docs/errors/codes
- Support: `support@paymos.io`

## License

MIT — Copyright (c) 2026 Paymos Labs. See [LICENSE](LICENSE).
