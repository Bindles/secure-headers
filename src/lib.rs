//! Security response headers shaped like the Ruby [`secure_headers`] gem.
//!
//! `secure-headers` builds a policy once and applies it to responses. It can
//! emit the headers as a plain [`http::HeaderMap`] or install them through the
//! optional `axum` middleware (feature `axum`).
//!
//! [`secure_headers`]: https://github.com/github/secure_headers
//!
//! # Quick start
//!
//! ```
//! use secure_headers::{Csp, Hsts, SecureHeaders};
//!
//! let policy = SecureHeaders::new()
//!     .csp(Csp::new().default_src(&["'self'"]).script_src(&["'self'", "https://cdn.example.com"]))
//!     .hsts(Hsts::one_year().include_subdomains());
//!
//! let headers = policy.headers();
//! assert_eq!(
//!     headers["content-security-policy"],
//!     "default-src 'self'; script-src 'self' https://cdn.example.com"
//! );
//! assert_eq!(headers["x-content-type-options"], "nosniff");
//! assert_eq!(headers["x-frame-options"], "SAMEORIGIN");
//! assert_eq!(headers["referrer-policy"], "strict-origin-when-cross-origin");
//! // HSTS is request-dependent: sent only for secure requests.
//! assert!(!headers.contains_key("strict-transport-security"));
//! assert_eq!(
//!     policy.headers_for(true)["strict-transport-security"],
//!     "max-age=31536000; includeSubDomains"
//! );
//! ```
//!
//! # Axum
//!
//! With the `axum` feature, the [`middleware`] function adds the policy
//! headers to every response and sends HSTS only when the request is secure
//! (an `https` URI or `x-forwarded-proto: https`).
//!
//! ```text
//! use axum::{middleware, routing::get, Router};
//! use secure_headers::SecureHeaders;
//!
//! let policy = SecureHeaders::new();
//! let app: Router = Router::new()
//!     .route("/", get(|| async { "ok" }))
//!     .layer(middleware::from_fn_with_state(policy, secure_headers::middleware));
//! ```
//!
//! # Defaults and limits
//!
//! [`SecureHeaders::new`] uses a smaller, stricter default policy than the
//! gem's legacy defaults: a short CSP, `nosniff`, `SAMEORIGIN` and
//! `strict-origin-when-cross-origin`. HSTS, Permissions-Policy, COOP and CORP
//! are opt-in. Values are stripped of control characters; CSP sources and
//! report values drop `;`, and Permissions-Policy allow values also drop `,`,
//! `=`, `(` and `)`, so a value cannot start a new directive or feature. There
//! is no per-request override hash and no Rails-style controller callback;
//! build a different policy value when a route needs one.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::fmt;

use http::{HeaderMap, HeaderName, HeaderValue};

/// Remove characters that would corrupt a header value (C0/C1 controls,
/// including CR and LF).
fn strip_controls(input: &str) -> String {
    input.chars().filter(|c| !c.is_control()).collect()
}

/// Sanitize a CSP source / report target: no control characters and no `;`
/// (so a value cannot start a new directive).
fn sanitize_source(input: &str) -> String {
    strip_controls(input).replace(';', "").trim().to_string()
}

/// Sanitize a Permissions-Policy allow value. Besides controls and `;`, policy
/// separators `,`, `=` and parentheses are removed so a value cannot close the
/// feature list or add another feature.
fn sanitize_permission_value(input: &str) -> String {
    strip_controls(input)
        .chars()
        .filter(|c| !matches!(c, ';' | ',' | '=' | '(' | ')'))
        .collect::<String>()
        .trim()
        .to_string()
}

/// Sanitize a directive/feature name: lowercase ASCII letters, digits and `-`.
fn sanitize_name(input: &str) -> String {
    strip_controls(input)
        .to_ascii_lowercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
        .collect()
}

/// Build a `HeaderValue` without panicking on unusual input.
fn header_value(raw: &str) -> HeaderValue {
    let clean = strip_controls(raw);
    HeaderValue::from_str(&clean).unwrap_or_else(|_| {
        let fallback: String = clean
            .chars()
            .filter(|c| c.is_ascii_graphic() || *c == ' ')
            .collect();
        HeaderValue::from_str(&fallback).unwrap_or_else(|_| HeaderValue::from_static(""))
    })
}

fn header_name(name: &'static str) -> HeaderName {
    HeaderName::from_static(name)
}

/// Content Security Policy (or `Content-Security-Policy-Report-Only`) value.
///
/// Directives are kept in the order they are added; adding the same directive
/// again replaces the earlier one in place. Values are sanitized: control
/// characters and `;` are removed so a source cannot inject a new directive.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Csp {
    directives: Vec<(String, Vec<String>)>,
}

impl Csp {
    /// An empty policy. Use the directive builders to fill it; an empty policy
    /// renders as an empty string.
    pub fn new() -> Csp {
        Csp {
            directives: Vec::new(),
        }
    }

    fn set(mut self, name: &str, sources: &[&str]) -> Csp {
        let name = sanitize_name(name);
        if name.is_empty() {
            return self;
        }
        let values: Vec<String> = sources
            .iter()
            .map(|s| sanitize_source(s))
            .filter(|s| !s.is_empty())
            .collect();
        self.replace(&name, values);
        self
    }

    fn replace(&mut self, name: &str, values: Vec<String>) {
        if let Some(slot) = self.directives.iter_mut().find(|(n, _)| n == name) {
            slot.1 = values;
        } else {
            self.directives.push((name.to_string(), values));
        }
    }

    fn bare(mut self, name: &str) -> Csp {
        let name = sanitize_name(name);
        if !name.is_empty() {
            self.replace(&name, Vec::new());
        }
        self
    }

    /// `default-src <sources>`
    pub fn default_src(self, sources: &[&str]) -> Csp {
        self.set("default-src", sources)
    }

    /// `script-src <sources>`
    pub fn script_src(self, sources: &[&str]) -> Csp {
        self.set("script-src", sources)
    }

    /// `style-src <sources>`
    pub fn style_src(self, sources: &[&str]) -> Csp {
        self.set("style-src", sources)
    }

    /// `img-src <sources>`
    pub fn img_src(self, sources: &[&str]) -> Csp {
        self.set("img-src", sources)
    }

    /// `connect-src <sources>`
    pub fn connect_src(self, sources: &[&str]) -> Csp {
        self.set("connect-src", sources)
    }

    /// `font-src <sources>`
    pub fn font_src(self, sources: &[&str]) -> Csp {
        self.set("font-src", sources)
    }

    /// `object-src <sources>`
    pub fn object_src(self, sources: &[&str]) -> Csp {
        self.set("object-src", sources)
    }

    /// `frame-src <sources>`
    pub fn frame_src(self, sources: &[&str]) -> Csp {
        self.set("frame-src", sources)
    }

    /// `frame-ancestors <sources>`
    pub fn frame_ancestors(self, sources: &[&str]) -> Csp {
        self.set("frame-ancestors", sources)
    }

    /// `base-uri <sources>`
    pub fn base_uri(self, sources: &[&str]) -> Csp {
        self.set("base-uri", sources)
    }

    /// `form-action <sources>`
    pub fn form_action(self, sources: &[&str]) -> Csp {
        self.set("form-action", sources)
    }

    /// `media-src <sources>`
    pub fn media_src(self, sources: &[&str]) -> Csp {
        self.set("media-src", sources)
    }

    /// `worker-src <sources>`
    pub fn worker_src(self, sources: &[&str]) -> Csp {
        self.set("worker-src", sources)
    }

    /// `manifest-src <sources>`
    pub fn manifest_src(self, sources: &[&str]) -> Csp {
        self.set("manifest-src", sources)
    }

    /// Add the bare `upgrade-insecure-requests` directive.
    pub fn upgrade_insecure_requests(self) -> Csp {
        self.bare("upgrade-insecure-requests")
    }

    /// Add `report-uri <uri>`. An empty value after sanitizing is ignored.
    pub fn report_uri(self, uri: &str) -> Csp {
        let uri = sanitize_source(uri);
        if uri.is_empty() {
            return self;
        }
        let mut csp = self;
        csp.replace("report-uri", vec![uri]);
        csp
    }

    /// Add `report-to <group>`. An empty value after sanitizing is ignored.
    pub fn report_to(self, group: &str) -> Csp {
        let group = sanitize_source(group);
        if group.is_empty() {
            return self;
        }
        let mut csp = self;
        csp.replace("report-to", vec![group]);
        csp
    }

    /// Add any directive. Empty `sources` renders a bare directive such as
    /// `upgrade-insecure-requests`.
    pub fn directive(self, name: &str, sources: &[&str]) -> Csp {
        self.set(name, sources)
    }

    /// Render the policy as a header value: directives joined by `"; "`.
    pub fn to_header_value(&self) -> String {
        self.directives
            .iter()
            .map(|(name, sources)| {
                if sources.is_empty() {
                    name.clone()
                } else {
                    format!("{name} {}", sources.join(" "))
                }
            })
            .collect::<Vec<_>>()
            .join("; ")
    }

    /// The directives in rendering order.
    pub fn directives(&self) -> &[(String, Vec<String>)] {
        &self.directives
    }
}

impl fmt::Display for Csp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_header_value())
    }
}

/// Strict Transport Security configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Hsts {
    /// `max-age` in seconds.
    pub max_age: u64,
    /// Add `; includeSubDomains`.
    pub include_subdomains: bool,
    /// Add `; preload`.
    pub preload: bool,
}

impl Hsts {
    /// HSTS with `max-age=<max_age>` and neither `includeSubDomains` nor
    /// `preload`.
    pub fn new(max_age: u64) -> Hsts {
        Hsts {
            max_age,
            include_subdomains: false,
            preload: false,
        }
    }

    /// One year: `max-age=31536000`.
    pub fn one_year() -> Hsts {
        Hsts::new(31_536_000)
    }

    /// Enable `includeSubDomains`.
    pub fn include_subdomains(mut self) -> Hsts {
        self.include_subdomains = true;
        self
    }

    /// Enable `preload`.
    pub fn preload(mut self) -> Hsts {
        self.preload = true;
        self
    }

    /// Render the `Strict-Transport-Security` header value.
    pub fn to_header_value(&self) -> String {
        let mut value = format!("max-age={}", self.max_age);
        if self.include_subdomains {
            value.push_str("; includeSubDomains");
        }
        if self.preload {
            value.push_str("; preload");
        }
        value
    }
}

/// `X-Frame-Options` value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameOptions {
    /// `DENY`
    Deny,
    /// `SAMEORIGIN`
    SameOrigin,
}

impl FrameOptions {
    /// Header value string.
    pub fn as_str(self) -> &'static str {
        match self {
            FrameOptions::Deny => "DENY",
            FrameOptions::SameOrigin => "SAMEORIGIN",
        }
    }
}

/// `Referrer-Policy` value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReferrerPolicy {
    /// `no-referrer`
    NoReferrer,
    /// `no-referrer-when-downgrade`
    NoReferrerWhenDowngrade,
    /// `origin`
    Origin,
    /// `strict-origin`
    StrictOrigin,
    /// `origin-when-cross-origin`
    OriginWhenCrossOrigin,
    /// `strict-origin-when-cross-origin`
    StrictOriginWhenCrossOrigin,
    /// `same-origin`
    SameOrigin,
    /// `unsafe-url`
    UnsafeUrl,
}

impl ReferrerPolicy {
    /// Header value string.
    pub fn as_str(self) -> &'static str {
        match self {
            ReferrerPolicy::NoReferrer => "no-referrer",
            ReferrerPolicy::NoReferrerWhenDowngrade => "no-referrer-when-downgrade",
            ReferrerPolicy::Origin => "origin",
            ReferrerPolicy::StrictOrigin => "strict-origin",
            ReferrerPolicy::OriginWhenCrossOrigin => "origin-when-cross-origin",
            ReferrerPolicy::StrictOriginWhenCrossOrigin => "strict-origin-when-cross-origin",
            ReferrerPolicy::SameOrigin => "same-origin",
            ReferrerPolicy::UnsafeUrl => "unsafe-url",
        }
    }
}

/// `Cross-Origin-Opener-Policy` value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CrossOriginPolicy {
    /// `unsafe-none`
    UnsafeNone,
    /// `same-origin`
    SameOrigin,
    /// `same-origin-allow-popups`
    SameOriginAllowPopups,
}

impl CrossOriginPolicy {
    /// Header value string.
    pub fn as_str(self) -> &'static str {
        match self {
            CrossOriginPolicy::UnsafeNone => "unsafe-none",
            CrossOriginPolicy::SameOrigin => "same-origin",
            CrossOriginPolicy::SameOriginAllowPopups => "same-origin-allow-popups",
        }
    }
}

/// `Cross-Origin-Resource-Policy` value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CrossOriginResourcePolicy {
    /// `same-site`
    SameSite,
    /// `same-origin`
    SameOrigin,
    /// `cross-origin`
    CrossOrigin,
}

impl CrossOriginResourcePolicy {
    /// Header value string.
    pub fn as_str(self) -> &'static str {
        match self {
            CrossOriginResourcePolicy::SameSite => "same-site",
            CrossOriginResourcePolicy::SameOrigin => "same-origin",
            CrossOriginResourcePolicy::CrossOrigin => "cross-origin",
        }
    }
}

/// `Permissions-Policy` value.
///
/// Each feature renders as `name=(allow values)` joined by `", "`. An empty
/// allow list renders as `name=()`, which disables the feature for everyone.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PermissionsPolicy {
    features: Vec<(String, Vec<String>)>,
}

impl PermissionsPolicy {
    /// An empty permissions policy.
    pub fn new() -> PermissionsPolicy {
        PermissionsPolicy {
            features: Vec::new(),
        }
    }

    /// Add or replace a feature. Values are emitted after removing control
    /// characters and policy separators `;`, `,`, `=`, `(` and `)` (for example
    /// `"self"` or `"\"https://example.com\""`), so a value cannot break out
    /// of the feature list or add another feature.
    pub fn feature(mut self, name: &str, allow: &[&str]) -> PermissionsPolicy {
        let name = sanitize_name(name);
        if name.is_empty() {
            return self;
        }
        let values: Vec<String> = allow
            .iter()
            .map(|v| sanitize_permission_value(v))
            .filter(|v| !v.is_empty())
            .collect();
        if let Some(slot) = self.features.iter_mut().find(|(n, _)| n == &name) {
            slot.1 = values;
        } else {
            self.features.push((name, values));
        }
        self
    }

    /// Render the header value. An empty policy renders as an empty string.
    pub fn to_header_value(&self) -> String {
        self.features
            .iter()
            .map(|(name, allow)| format!("{name}=({})", allow.join(" ")))
            .collect::<Vec<_>>()
            .join(", ")
    }

    /// The features in rendering order.
    pub fn features(&self) -> &[(String, Vec<String>)] {
        &self.features
    }
}

impl fmt::Display for PermissionsPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_header_value())
    }
}

/// A security header policy.
///
/// Build it with the chainable methods and call [`SecureHeaders::headers`] or
/// [`SecureHeaders::headers_for`] to get the headers. Cloning a policy is
/// cheap; one policy can be shared across routes.
#[derive(Debug, Clone)]
pub struct SecureHeaders {
    csp: Option<Csp>,
    csp_report_only: Option<Csp>,
    hsts: Option<Hsts>,
    x_frame_options: Option<FrameOptions>,
    x_content_type_options: bool,
    referrer_policy: Option<ReferrerPolicy>,
    permissions_policy: Option<PermissionsPolicy>,
    cross_origin_opener_policy: Option<CrossOriginPolicy>,
    cross_origin_resource_policy: Option<CrossOriginResourcePolicy>,
}

impl Default for SecureHeaders {
    fn default() -> SecureHeaders {
        SecureHeaders::new()
    }
}

impl SecureHeaders {
    /// Secure defaults:
    ///
    /// - `Content-Security-Policy: default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'`
    /// - `X-Content-Type-Options: nosniff`
    /// - `X-Frame-Options: SAMEORIGIN`
    /// - `Referrer-Policy: strict-origin-when-cross-origin`
    ///
    /// HSTS, Permissions-Policy, COOP and CORP are not set until configured.
    pub fn new() -> SecureHeaders {
        SecureHeaders {
            csp: Some(
                Csp::new()
                    .default_src(&["'self'"])
                    .object_src(&["'none'"])
                    .base_uri(&["'self'"])
                    .frame_ancestors(&["'self'"]),
            ),
            csp_report_only: None,
            hsts: None,
            x_frame_options: Some(FrameOptions::SameOrigin),
            x_content_type_options: true,
            referrer_policy: Some(ReferrerPolicy::StrictOriginWhenCrossOrigin),
            permissions_policy: None,
            cross_origin_opener_policy: None,
            cross_origin_resource_policy: None,
        }
    }

    /// Replace the `Content-Security-Policy` header.
    pub fn csp(mut self, csp: Csp) -> SecureHeaders {
        self.csp = Some(csp);
        self
    }

    /// Set `Content-Security-Policy-Report-Only` (does not replace the
    /// enforcing CSP).
    pub fn csp_report_only(mut self, csp: Csp) -> SecureHeaders {
        self.csp_report_only = Some(csp);
        self
    }

    /// Remove the `Content-Security-Policy` header.
    pub fn without_csp(mut self) -> SecureHeaders {
        self.csp = None;
        self
    }

    /// Configure HSTS. The header is only sent by [`SecureHeaders::headers_for`]
    /// (or the axum middleware) for secure requests.
    pub fn hsts(mut self, hsts: Hsts) -> SecureHeaders {
        self.hsts = Some(hsts);
        self
    }

    /// Set `X-Frame-Options`.
    pub fn x_frame_options(mut self, value: FrameOptions) -> SecureHeaders {
        self.x_frame_options = Some(value);
        self
    }

    /// Enable or disable `X-Content-Type-Options: nosniff`.
    pub fn x_content_type_options(mut self, enabled: bool) -> SecureHeaders {
        self.x_content_type_options = enabled;
        self
    }

    /// Set `Referrer-Policy`.
    pub fn referrer_policy(mut self, value: ReferrerPolicy) -> SecureHeaders {
        self.referrer_policy = Some(value);
        self
    }

    /// Set `Permissions-Policy`.
    pub fn permissions_policy(mut self, value: PermissionsPolicy) -> SecureHeaders {
        self.permissions_policy = Some(value);
        self
    }

    /// Set `Cross-Origin-Opener-Policy`.
    pub fn cross_origin_opener_policy(mut self, value: CrossOriginPolicy) -> SecureHeaders {
        self.cross_origin_opener_policy = Some(value);
        self
    }

    /// Set `Cross-Origin-Resource-Policy`.
    pub fn cross_origin_resource_policy(
        mut self,
        value: CrossOriginResourcePolicy,
    ) -> SecureHeaders {
        self.cross_origin_resource_policy = Some(value);
        self
    }

    /// All configured headers except HSTS, which depends on the request being
    /// secure.
    pub fn headers(&self) -> HeaderMap {
        let mut headers = HeaderMap::new();
        if let Some(csp) = &self.csp {
            headers.insert(
                header_name("content-security-policy"),
                header_value(&csp.to_header_value()),
            );
        }
        if let Some(csp) = &self.csp_report_only {
            headers.insert(
                header_name("content-security-policy-report-only"),
                header_value(&csp.to_header_value()),
            );
        }
        if self.x_content_type_options {
            headers.insert(
                header_name("x-content-type-options"),
                HeaderValue::from_static("nosniff"),
            );
        }
        if let Some(frame_options) = self.x_frame_options {
            headers.insert(
                header_name("x-frame-options"),
                HeaderValue::from_static(frame_options.as_str()),
            );
        }
        if let Some(referrer_policy) = self.referrer_policy {
            headers.insert(
                header_name("referrer-policy"),
                HeaderValue::from_static(referrer_policy.as_str()),
            );
        }
        if let Some(permissions_policy) = &self.permissions_policy {
            headers.insert(
                header_name("permissions-policy"),
                header_value(&permissions_policy.to_header_value()),
            );
        }
        if let Some(coop) = self.cross_origin_opener_policy {
            headers.insert(
                header_name("cross-origin-opener-policy"),
                HeaderValue::from_static(coop.as_str()),
            );
        }
        if let Some(corp) = self.cross_origin_resource_policy {
            headers.insert(
                header_name("cross-origin-resource-policy"),
                HeaderValue::from_static(corp.as_str()),
            );
        }
        headers
    }

    /// The configured `Strict-Transport-Security` value, if HSTS is enabled.
    pub fn hsts_header(&self) -> Option<HeaderValue> {
        self.hsts.map(|hsts| header_value(&hsts.to_header_value()))
    }

    /// All headers for a request. HSTS is added only when `secure_request` is
    /// true and HSTS is configured.
    pub fn headers_for(&self, secure_request: bool) -> HeaderMap {
        let mut headers = self.headers();
        if secure_request {
            if let Some(value) = self.hsts_header() {
                headers.insert(header_name("strict-transport-security"), value);
            }
        }
        headers
    }
}

#[cfg(feature = "axum")]
fn is_secure_request<B>(req: &http::Request<B>) -> bool {
    if req
        .uri()
        .scheme_str()
        .is_some_and(|scheme| scheme.eq_ignore_ascii_case("https"))
    {
        return true;
    }
    req.headers()
        .get("x-forwarded-proto")
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| {
            value
                .split(',')
                .next()
                .is_some_and(|proto| proto.trim().eq_ignore_ascii_case("https"))
        })
}

/// axum middleware that adds the policy headers to every response.
///
/// Install it with
/// `Router::layer(axum::middleware::from_fn_with_state(policy, secure_headers::middleware))`.
/// HSTS is sent only when the request is secure: its URI scheme is `https` or
/// the first value of `x-forwarded-proto` is `https` (case-insensitive).
/// Existing policy headers on the response are replaced by the policy.
#[cfg(feature = "axum")]
pub async fn middleware(
    axum::extract::State(policy): axum::extract::State<SecureHeaders>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let secure_request = is_secure_request(&req);
    let mut response = next.run(req).await;
    let headers = response.headers_mut();
    for (name, value) in policy.headers_for(secure_request).iter() {
        headers.insert(name.clone(), value.clone());
    }
    response
}
