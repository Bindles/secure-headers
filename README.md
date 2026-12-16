# secure-headers

[![CI](https://github.com/Bindles/secure-headers/actions/workflows/ci.yml/badge.svg)](https://github.com/Bindles/secure-headers/actions/workflows/ci.yml)

Security response headers shaped like the Ruby `secure_headers` gem: CSP, HSTS,
frame options, content-type sniffing, referrer policy, permissions policy and
cross-origin policies, with an optional axum middleware.

**Ports:** [`secure_headers`](https://github.com/github/secure_headers).

Part of [#rustports](https://github.com/Bindles/bindles#rust-ports-rustports).

Online: [GitHub][port-repo] · [Docs][port-docs] ·
[How and why][port-blog] · [Map][port-map].

[port-repo]: https://github.com/Bindles/secure-headers
[port-docs]: https://bindles-rust-ports-7k5h3q.freebuff.site/docs/secure-headers
[port-blog]: https://bindles-rust-ports-7k5h3q.freebuff.site/blog/secure-headers-how-and-why
[port-map]: https://github.com/Bindles/bindles#rust-ports-rustports

## Install

Not on crates.io yet. Use a git dependency:

```toml
[dependencies]
secure-headers = { git = "https://github.com/Bindles/secure-headers" }
```

For the Axum middleware, enable the feature instead:
`secure-headers = { git = "https://github.com/Bindles/secure-headers", features = ["axum"] }` (and
add `axum = "0.8"` to the application).

Default dependencies: `http`.

## Quick start

```rust
use secure_headers::{Csp, Hsts, SecureHeaders};

let policy = SecureHeaders::new()
    .csp(Csp::new().default_src(&["'self'"]).script_src(&["'self'", "https://cdn.example.com"]))
    .hsts(Hsts::one_year().include_subdomains());

let headers = policy.headers();
assert_eq!(
    headers["content-security-policy"],
    "default-src 'self'; script-src 'self' https://cdn.example.com"
);
assert_eq!(headers["x-content-type-options"], "nosniff");
assert_eq!(headers["x-frame-options"], "SAMEORIGIN");
assert_eq!(headers["referrer-policy"], "strict-origin-when-cross-origin");
// HSTS is only sent for secure requests.
assert!(!headers.contains_key("strict-transport-security"));
assert_eq!(
    policy.headers_for(true)["strict-transport-security"],
    "max-age=31536000; includeSubDomains"
);
```

## Axum middleware

```rust
use axum::{middleware, routing::get, Router};
use secure_headers::{Hsts, SecureHeaders};

let policy = SecureHeaders::new().hsts(Hsts::one_year());
let app: Router = Router::new()
    .route("/", get(|| async { "ok" }))
    .layer(middleware::from_fn_with_state(policy, secure_headers::middleware));
```

The middleware calls the inner service, then inserts every policy header on
the response (replacing an existing value with the same name). A request is
treated as secure when its URI scheme is `https` or the first value of
`x-forwarded-proto` is `https` (case-insensitive); HSTS is added only then.

## API

| Item | Purpose |
|---|---|
| `SecureHeaders::new()` / `Default` | Secure default policy (CSP, nosniff, SAMEORIGIN, strict-origin-when-cross-origin) |
| `.csp(Csp)` / `.csp_report_only(Csp)` / `.without_csp()` | Replace enforcing CSP, add report-only CSP, or remove CSP |
| `.hsts(Hsts)` | Configure HSTS (sent only for secure requests) |
| `.x_frame_options(FrameOptions)` | `Deny` (`DENY`) or `SameOrigin` (`SAMEORIGIN`) |
| `.x_content_type_options(bool)` | Add or remove `X-Content-Type-Options: nosniff` |
| `.referrer_policy(ReferrerPolicy)` | All 8 standard values |
| `.permissions_policy(PermissionsPolicy)` | `feature(name, allow)` builder, rendered as `name=(...)`, comma-space separated |
| `.cross_origin_opener_policy(CrossOriginPolicy)` | `unsafe-none`, `same-origin`, `same-origin-allow-popups` |
| `.cross_origin_resource_policy(CrossOriginResourcePolicy)` | `same-site`, `same-origin`, `cross-origin` |
| `.headers()` | `http::HeaderMap` of all headers except HSTS |
| `.hsts_header()` | `Option<HeaderValue>` for the configured HSTS header |
| `.headers_for(secure)` | All headers, plus HSTS when `secure` is true and configured |
| `Csp::new()` + directive builders | `default_src`, `script_src`, `style_src`, `img_src`, `connect_src`, `font_src`, `object_src`, `frame_src`, `frame_ancestors`, `base_uri`, `form_action`, `media_src`, `worker_src`, `manifest_src`, `upgrade_insecure_requests`, `report_uri`, `report_to`, `directive` |
| `Csp::to_header_value()`, `directives()`, `Display` | `"; "`-joined directives (bare directives have no sources), read-only directive list and display formatting |
| `PermissionsPolicy::features()`, `Display` | Read-only `(name, allow)` list and header-value display formatting |
| `Hsts { max_age, include_subdomains, preload }`, `Hsts::new(secs)`, `Hsts::one_year()`, `.include_subdomains()`, `.preload()` | Public fields and builders for `max-age=...; includeSubDomains; preload` |
| `FrameOptions::as_str`, `ReferrerPolicy::as_str`, `CrossOriginPolicy::as_str`, `CrossOriginResourcePolicy::as_str` | Header value strings for every enum variant |
| `secure_headers::middleware` (feature `axum`) | Middleware for `from_fn_with_state(policy, ...)` |

## Behaviour notes and divergences

- **Defaults are stricter than the gem.** `SecureHeaders::new()` sets
  `default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'`
  instead of the gem's legacy CSP. HSTS, Permissions-Policy, COOP and CORP are
  opt-in (the gem has its own legacy defaults for some of them).
- **Sanitising.** Control characters (including CR/LF) are stripped from every
  value. CSP sources and report values drop `;` so a source cannot start a new
  directive, and Permissions-Policy allow values also drop `,`, `=`, `(` and
  `)` so a value cannot close a feature list or add another feature. Non-ASCII
  values fall back to visible ASCII if `http::HeaderValue` rejects them.
  Nothing panics on unusual input.
- **Repeated directives.** Adding the same directive/feature again replaces it
  in place, keeping its original position. Directive/feature names are
  lowercased and reduced to ASCII letters, digits and `-`; a name that becomes
  empty is ignored. Empty Permissions-Policy allow values are dropped, so a
  feature with no remaining values renders as `name=()`.
- **Empty CSP.** `Csp::new()` is empty and renders `""`; setting it as the
  policy CSP emits an empty header value. Use `.without_csp()` to remove the
  header instead.
- **`headers()` never includes HSTS.** HSTS depends on the request being
  secure; use `headers_for(true)` or the axum middleware. `hsts_header()`
  returns the rendered HSTS value when configured, independent of the request.
- **Middleware overwrites policy headers.** If a handler sets e.g.
  `x-frame-options`, the policy value replaces it. Headers the policy does not
  set (or disabled ones, like `x_content_type_options(false)`) are touched only
  if the policy sets them.
- **Secure detection** uses the URI scheme or the first comma-separated value
  of `x-forwarded-proto`. `Forwarded: proto=https` is not parsed.

## Limits

- No per-request overrides hash and no route-specific callbacks; build a
  separate `SecureHeaders` value per route if needed.
- No `Secure-Headers` report collector, no CSP nonce/hash generation, and no
  Referrer-Policy fallback chains beyond the single configured value.
- CSP `report-uri`/`report-to` are single values (calling again replaces).
- HSTS is not computed from the request scheme for `headers()`; the caller
  decides via `headers_for(secure)`.

## Tests

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-features
```

The suite covers the secure defaults, every enum variant and header toggle,
CSP directive builders and sanitization (including header/directive injection
attempts), Permissions-Policy rendering, replacement and separator
sanitization, HSTS variants, unusual non-ASCII input, header-map validity and
the Axum middleware's secure-request detection, header replacement and
forwarded-proto handling.

## License

MIT. See [LICENSE](LICENSE).
