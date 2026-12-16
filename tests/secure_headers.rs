use http::{HeaderMap, HeaderValue};
use secure_headers::{
    CrossOriginPolicy, CrossOriginResourcePolicy, Csp, FrameOptions, Hsts, PermissionsPolicy,
    ReferrerPolicy, SecureHeaders,
};

fn value<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|v| v.to_str().ok())
}

#[test]
fn defaults_are_the_documented_secure_set() {
    let headers = SecureHeaders::new().headers();

    assert_eq!(
        value(&headers, "content-security-policy"),
        Some("default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'")
    );
    assert_eq!(value(&headers, "x-content-type-options"), Some("nosniff"));
    assert_eq!(value(&headers, "x-frame-options"), Some("SAMEORIGIN"));
    assert_eq!(
        value(&headers, "referrer-policy"),
        Some("strict-origin-when-cross-origin")
    );

    // Opt-in headers are absent by default.
    assert!(!headers.contains_key("strict-transport-security"));
    assert!(!headers.contains_key("permissions-policy"));
    assert!(!headers.contains_key("cross-origin-opener-policy"));
    assert!(!headers.contains_key("cross-origin-resource-policy"));
    assert!(!headers.contains_key("content-security-policy-report-only"));
    assert_eq!(headers.len(), 4);
}

#[test]
fn default_impl_matches_new() {
    assert_eq!(
        SecureHeaders::default().headers(),
        SecureHeaders::new().headers()
    );
    assert_eq!(Csp::default(), Csp::new());
    assert_eq!(PermissionsPolicy::default(), PermissionsPolicy::new());
}

#[test]
fn csp_and_report_only_toggles() {
    let policy = SecureHeaders::new()
        .csp(Csp::new().default_src(&["'none'"]))
        .csp_report_only(
            Csp::new()
                .default_src(&["'self'"])
                .report_uri("https://example.com/csp-report"),
        );

    let headers = policy.headers();
    assert_eq!(
        value(&headers, "content-security-policy"),
        Some("default-src 'none'")
    );
    assert_eq!(
        value(&headers, "content-security-policy-report-only"),
        Some("default-src 'self'; report-uri https://example.com/csp-report")
    );

    let without = SecureHeaders::new().without_csp().headers();
    assert!(!without.contains_key("content-security-policy"));
    assert_eq!(value(&without, "x-content-type-options"), Some("nosniff"));
}

#[test]
fn header_toggles_replace_or_remove_defaults() {
    let headers = SecureHeaders::new()
        .x_frame_options(FrameOptions::Deny)
        .x_content_type_options(false)
        .referrer_policy(ReferrerPolicy::NoReferrer)
        .permissions_policy(
            PermissionsPolicy::new()
                .feature("camera", &[])
                .feature("geolocation", &["self", "\"https://example.com\""]),
        )
        .cross_origin_opener_policy(CrossOriginPolicy::SameOrigin)
        .cross_origin_resource_policy(CrossOriginResourcePolicy::SameSite)
        .headers();

    assert_eq!(value(&headers, "x-frame-options"), Some("DENY"));
    assert!(!headers.contains_key("x-content-type-options"));
    assert_eq!(value(&headers, "referrer-policy"), Some("no-referrer"));
    assert_eq!(
        value(&headers, "permissions-policy"),
        Some("camera=(), geolocation=(self \"https://example.com\")")
    );
    assert_eq!(
        value(&headers, "cross-origin-opener-policy"),
        Some("same-origin")
    );
    assert_eq!(
        value(&headers, "cross-origin-resource-policy"),
        Some("same-site")
    );
}

#[test]
fn every_frame_option_value() {
    assert_eq!(FrameOptions::Deny.as_str(), "DENY");
    assert_eq!(FrameOptions::SameOrigin.as_str(), "SAMEORIGIN");

    let deny = SecureHeaders::new()
        .x_frame_options(FrameOptions::Deny)
        .headers();
    assert_eq!(value(&deny, "x-frame-options"), Some("DENY"));
}

#[test]
fn every_referrer_policy_value() {
    let cases = [
        (ReferrerPolicy::NoReferrer, "no-referrer"),
        (
            ReferrerPolicy::NoReferrerWhenDowngrade,
            "no-referrer-when-downgrade",
        ),
        (ReferrerPolicy::Origin, "origin"),
        (ReferrerPolicy::StrictOrigin, "strict-origin"),
        (
            ReferrerPolicy::OriginWhenCrossOrigin,
            "origin-when-cross-origin",
        ),
        (
            ReferrerPolicy::StrictOriginWhenCrossOrigin,
            "strict-origin-when-cross-origin",
        ),
        (ReferrerPolicy::SameOrigin, "same-origin"),
        (ReferrerPolicy::UnsafeUrl, "unsafe-url"),
    ];

    for (policy, expected) in cases {
        let headers = SecureHeaders::new().referrer_policy(policy).headers();
        assert_eq!(value(&headers, "referrer-policy"), Some(expected));
    }
}

#[test]
fn every_cross_origin_policy_value() {
    let opener_cases = [
        (CrossOriginPolicy::UnsafeNone, "unsafe-none"),
        (CrossOriginPolicy::SameOrigin, "same-origin"),
        (
            CrossOriginPolicy::SameOriginAllowPopups,
            "same-origin-allow-popups",
        ),
    ];
    for (policy, expected) in opener_cases {
        let headers = SecureHeaders::new()
            .cross_origin_opener_policy(policy)
            .headers();
        assert_eq!(
            value(&headers, "cross-origin-opener-policy"),
            Some(expected)
        );
    }

    let resource_cases = [
        (CrossOriginResourcePolicy::SameSite, "same-site"),
        (CrossOriginResourcePolicy::SameOrigin, "same-origin"),
        (CrossOriginResourcePolicy::CrossOrigin, "cross-origin"),
    ];
    for (policy, expected) in resource_cases {
        let headers = SecureHeaders::new()
            .cross_origin_resource_policy(policy)
            .headers();
        assert_eq!(
            value(&headers, "cross-origin-resource-policy"),
            Some(expected)
        );
    }
}

#[test]
fn hsts_header_variants() {
    assert_eq!(Hsts::new(300).to_header_value(), "max-age=300");
    assert_eq!(
        Hsts::new(300).include_subdomains().to_header_value(),
        "max-age=300; includeSubDomains"
    );
    assert_eq!(
        Hsts::new(300).preload().to_header_value(),
        "max-age=300; preload"
    );
    assert_eq!(
        Hsts::new(300)
            .include_subdomains()
            .preload()
            .to_header_value(),
        "max-age=300; includeSubDomains; preload"
    );
    assert_eq!(Hsts::one_year().to_header_value(), "max-age=31536000");
    assert_eq!(Hsts::new(0).to_header_value(), "max-age=0");
}

#[test]
fn hsts_is_opt_in_and_request_dependent() {
    let plain = SecureHeaders::new();
    assert!(plain.hsts_header().is_none());
    assert!(!plain
        .headers_for(true)
        .contains_key("strict-transport-security"));

    let policy = SecureHeaders::new().hsts(Hsts::one_year().include_subdomains().preload());

    assert_eq!(
        policy.hsts_header(),
        Some(HeaderValue::from_static(
            "max-age=31536000; includeSubDomains; preload"
        ))
    );
    // headers() never carries HSTS, even when configured.
    assert!(!policy.headers().contains_key("strict-transport-security"));
    // headers_for(false) matches headers().
    assert_eq!(policy.headers_for(false), policy.headers());
    // headers_for(true) adds exactly the HSTS header.
    let secure = policy.headers_for(true);
    assert_eq!(
        value(&secure, "strict-transport-security"),
        Some("max-age=31536000; includeSubDomains; preload")
    );
    assert_eq!(value(&secure, "x-content-type-options"), Some("nosniff"));
    assert_eq!(secure.len(), policy.headers().len() + 1);
}

#[test]
fn csp_builder_covers_every_directive() {
    let csp = Csp::new()
        .default_src(&["'self'"])
        .script_src(&["'self'", "https://cdn.example.com"])
        .style_src(&["'self'"])
        .img_src(&["'self'", "data:"])
        .connect_src(&["'self'"])
        .font_src(&["'self'"])
        .object_src(&["'none'"])
        .frame_src(&["https://frames.example.com"])
        .frame_ancestors(&["'self'"])
        .base_uri(&["'self'"])
        .form_action(&["'self'"])
        .media_src(&["https://media.example.com"])
        .worker_src(&["'self'"])
        .manifest_src(&["'self'"]);

    assert_eq!(
        csp.to_header_value(),
        "default-src 'self'; script-src 'self' https://cdn.example.com; style-src 'self'; \
         img-src 'self' data:; connect-src 'self'; font-src 'self'; object-src 'none'; \
         frame-src https://frames.example.com; frame-ancestors 'self'; base-uri 'self'; \
         form-action 'self'; media-src https://media.example.com; worker-src 'self'; \
         manifest-src 'self'"
    );
    assert_eq!(csp.directives().len(), 14);
    assert_eq!(csp.to_string(), csp.to_header_value());
}

#[test]
fn csp_bare_directives_and_reports() {
    let csp = Csp::new()
        .default_src(&["'self'"])
        .upgrade_insecure_requests()
        .report_uri("https://example.com/csp-report")
        .report_to("csp-endpoint");

    assert_eq!(
        csp.to_header_value(),
        "default-src 'self'; upgrade-insecure-requests; \
         report-uri https://example.com/csp-report; report-to csp-endpoint"
    );

    let custom = Csp::new()
        .directive("require-trusted-types-for", &["'script'"])
        .directive("sandbox", &[]);
    assert_eq!(
        custom.to_header_value(),
        "require-trusted-types-for 'script'; sandbox"
    );

    // Empty report values are ignored rather than rendering bare directives.
    let ignored = Csp::new()
        .default_src(&["'self'"])
        .report_uri("")
        .report_to("   ");
    assert_eq!(ignored.to_header_value(), "default-src 'self'");
}

#[test]
fn csp_replaces_repeated_directives_in_place() {
    let csp = Csp::new()
        .default_src(&["'self'"])
        .script_src(&["'self'"])
        .script_src(&["https://cdn.example.com"])
        .default_src(&["'none'"]);

    assert_eq!(
        csp.to_header_value(),
        "default-src 'none'; script-src https://cdn.example.com"
    );
    assert_eq!(
        csp.directives(),
        &[
            ("default-src".to_string(), vec!["'none'".to_string()]),
            (
                "script-src".to_string(),
                vec!["https://cdn.example.com".to_string()]
            ),
        ]
    );
}

#[test]
fn csp_empty_renders_empty_string() {
    assert_eq!(Csp::new().to_header_value(), "");
    let headers = SecureHeaders::new().csp(Csp::new()).headers();
    assert_eq!(value(&headers, "content-security-policy"), Some(""));
}

#[test]
fn csp_strips_newlines_and_semicolons_from_sources() {
    let csp = Csp::new()
        .default_src(&["'self'\r\nX-Injected: 1", "https://a.example/\u{0007}path"])
        .directive("Report-To\r\nEvil", &["a;b"])
        .report_uri("https://example.com/r\r\nSet-Cookie: a=b; Path=/");

    let rendered = csp.to_header_value();
    assert!(!rendered.contains('\r'));
    assert!(!rendered.contains('\n'));
    assert_eq!(
        rendered,
        "default-src 'self'X-Injected: 1 https://a.example/path; \
         report-toevil ab; report-uri https://example.com/rSet-Cookie: a=b Path=/"
    );
    assert_eq!(rendered.matches("; ").count(), 2);
    assert_eq!(csp.directives().len(), 3);
}

#[test]
fn injecting_sources_cannot_add_a_header() {
    let policy = SecureHeaders::new().csp(
        Csp::new()
            .default_src(&["'self'\r\nX-Injected: 1"])
            .report_uri("https://example.com/\r\nSet-Cookie: a=b"),
    );
    let headers = policy.headers();

    assert_eq!(headers.len(), 4);
    assert!(!headers.contains_key("x-injected"));
    assert!(!headers.contains_key("set-cookie"));
    let csp = value(&headers, "content-security-policy").unwrap();
    assert!(!csp.contains('\r') && !csp.contains('\n'));
    assert!(csp.starts_with("default-src 'self'X-Injected: 1; report-uri "));
}

#[test]
fn unusual_header_inputs_do_not_panic() {
    let policy = SecureHeaders::new()
        .csp(Csp::new().default_src(&["'self'", "https://例え.jp/\u{0000}path"]))
        .permissions_policy(
            PermissionsPolicy::new()
                .feature("camera", &[])
                .feature("microphone", &["'none'\r\n"]),
        );
    let headers = policy.headers();
    assert!(headers.get("content-security-policy").is_some());
    assert!(headers.get("permissions-policy").is_some());
    assert!(!headers.contains_key("x-injected"));
}

#[test]
fn permissions_policy_rendering_and_replacement() {
    let policy = PermissionsPolicy::new()
        .feature("camera", &[])
        .feature("geolocation", &["self", "\"https://example.com\""])
        .feature("payment", &["self"])
        .feature("payment", &[]);

    assert_eq!(
        policy.to_header_value(),
        "camera=(), geolocation=(self \"https://example.com\"), payment=()"
    );
    assert_eq!(policy.to_string(), policy.to_header_value());
    assert_eq!(policy.features().len(), 3);
    assert_eq!(
        policy.features(),
        &[
            ("camera".to_string(), vec![]),
            (
                "geolocation".to_string(),
                vec!["self".to_string(), "\"https://example.com\"".to_string()]
            ),
            ("payment".to_string(), vec![]),
        ]
    );

    let headers = SecureHeaders::new().permissions_policy(policy).headers();
    assert_eq!(
        value(&headers, "permissions-policy"),
        Some("camera=(), geolocation=(self \"https://example.com\"), payment=()")
    );

    // Invalid feature names are ignored, repeated sanitized names replace.
    let cleaned = PermissionsPolicy::new()
        .feature("   ", &["self"])
        .feature("Fullscreen", &["self"])
        .feature("fullscreen", &[]);
    assert_eq!(cleaned.to_header_value(), "fullscreen=()");
}

#[test]
fn headers_map_values_are_valid() {
    let policy = SecureHeaders::new()
        .hsts(Hsts::new(60).preload())
        .permissions_policy(PermissionsPolicy::new().feature("usb", &[]));
    let headers = policy.headers_for(true);

    for (name, value) in headers.iter() {
        assert!(value.to_str().is_ok(), "header {name} is not ASCII text");
    }
}

#[cfg(feature = "axum")]
mod middleware_tests {
    use super::*;
    use axum::body::Body;
    use axum::routing::get;
    use axum::Router;
    use http::{Request, StatusCode};
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    async fn body_text(response: axum::response::Response) -> String {
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        String::from_utf8(bytes.to_vec()).unwrap()
    }

    fn app(policy: SecureHeaders) -> Router {
        Router::new().route("/", get(|| async { "ok" })).layer(
            axum::middleware::from_fn_with_state(policy, secure_headers::middleware),
        )
    }

    #[tokio::test]
    async fn default_policy_applies_headers_on_plain_http() {
        let policy = SecureHeaders::new().hsts(Hsts::one_year().include_subdomains());
        let response = app(policy)
            .oneshot(
                Request::builder()
                    .uri("http://example.com/")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let headers = response.headers();
        assert_eq!(
            value(headers, "content-security-policy"),
            Some("default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'")
        );
        assert_eq!(value(headers, "x-content-type-options"), Some("nosniff"));
        assert_eq!(value(headers, "x-frame-options"), Some("SAMEORIGIN"));
        assert_eq!(
            value(headers, "referrer-policy"),
            Some("strict-origin-when-cross-origin")
        );
        // HSTS is withheld on insecure requests.
        assert!(!headers.contains_key("strict-transport-security"));
        assert_eq!(body_text(response).await, "ok");
    }

    #[tokio::test]
    async fn https_uri_gets_hsts() {
        let policy = SecureHeaders::new().hsts(Hsts::one_year().include_subdomains());
        let response = app(policy)
            .oneshot(
                Request::builder()
                    .uri("https://example.com/")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(
            value(response.headers(), "strict-transport-security"),
            Some("max-age=31536000; includeSubDomains")
        );
    }

    #[tokio::test]
    async fn forwarded_proto_https_is_secure() {
        let policy = SecureHeaders::new().hsts(Hsts::new(600).preload());

        for proto in ["https", "HTTPS", "https, http", " https "] {
            let response = app(policy.clone())
                .oneshot(
                    Request::builder()
                        .uri("http://example.com/")
                        .header("x-forwarded-proto", proto)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                value(response.headers(), "strict-transport-security"),
                Some("max-age=600; preload"),
                "proto {proto:?} should be treated as secure"
            );
        }
    }

    #[tokio::test]
    async fn forwarded_proto_http_is_not_secure() {
        let policy = SecureHeaders::new().hsts(Hsts::new(600));
        for proto in ["http", "http, https", ""] {
            let response = app(policy.clone())
                .oneshot(
                    Request::builder()
                        .uri("http://example.com/")
                        .header("x-forwarded-proto", proto)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert!(
                !response.headers().contains_key("strict-transport-security"),
                "proto {proto:?} should not be treated as secure"
            );
        }
    }

    #[tokio::test]
    async fn https_without_configured_hsts_has_no_hsts_header() {
        let response = app(SecureHeaders::new())
            .oneshot(
                Request::builder()
                    .uri("https://example.com/")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert!(!response.headers().contains_key("strict-transport-security"));
        assert_eq!(
            value(response.headers(), "x-frame-options"),
            Some("SAMEORIGIN")
        );
    }

    #[tokio::test]
    async fn middleware_replaces_response_headers_with_policy() {
        let app = Router::new()
            .route(
                "/",
                get(|| async {
                    (
                        [
                            ("x-frame-options", "ALLOWALL"),
                            ("x-content-type-options", "sniff"),
                            ("x-keep-me", "yes"),
                        ],
                        "ok",
                    )
                }),
            )
            .layer(axum::middleware::from_fn_with_state(
                SecureHeaders::new()
                    .x_frame_options(FrameOptions::Deny)
                    .x_content_type_options(false),
                secure_headers::middleware,
            ));

        let response = app
            .oneshot(
                Request::builder()
                    .uri("http://example.com/")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let headers = response.headers();
        assert_eq!(value(headers, "x-frame-options"), Some("DENY"));
        // Disabled policy headers are not added, but an application header is
        // not removed unless the policy sets it.
        assert_eq!(value(headers, "x-content-type-options"), Some("sniff"));
        assert_eq!(value(headers, "x-keep-me"), Some("yes"));
        assert_eq!(body_text(response).await, "ok");
    }

    #[tokio::test]
    async fn custom_policy_is_applied_in_full() {
        let policy = SecureHeaders::new()
            .csp(Csp::new().default_src(&["'none'"]).script_src(&["'self'"]))
            .csp_report_only(Csp::new().default_src(&["'self'"]))
            .hsts(Hsts::new(120).include_subdomains().preload())
            .x_frame_options(FrameOptions::Deny)
            .referrer_policy(ReferrerPolicy::Origin)
            .permissions_policy(PermissionsPolicy::new().feature("camera", &[]))
            .cross_origin_opener_policy(CrossOriginPolicy::SameOriginAllowPopups)
            .cross_origin_resource_policy(CrossOriginResourcePolicy::CrossOrigin);

        let response = app(policy)
            .oneshot(
                Request::builder()
                    .uri("https://example.com/")
                    .header("x-forwarded-proto", "https")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let headers = response.headers();

        assert_eq!(
            value(headers, "content-security-policy"),
            Some("default-src 'none'; script-src 'self'")
        );
        assert_eq!(
            value(headers, "content-security-policy-report-only"),
            Some("default-src 'self'")
        );
        assert_eq!(
            value(headers, "strict-transport-security"),
            Some("max-age=120; includeSubDomains; preload")
        );
        assert_eq!(value(headers, "x-frame-options"), Some("DENY"));
        assert_eq!(value(headers, "referrer-policy"), Some("origin"));
        assert_eq!(value(headers, "permissions-policy"), Some("camera=()"));
        assert_eq!(
            value(headers, "cross-origin-opener-policy"),
            Some("same-origin-allow-popups")
        );
        assert_eq!(
            value(headers, "cross-origin-resource-policy"),
            Some("cross-origin")
        );
    }
}

#[test]
fn permissions_policy_separators_cannot_inject_features() {
    let policy = PermissionsPolicy::new()
        .feature("camera", &["self), microphone=(*"])
        .feature("geolocation", &["self; camera=(*"]);
    assert_eq!(
        policy.to_header_value(),
        "camera=(self microphone*), geolocation=(self camera*)"
    );
    assert_eq!(policy.to_header_value().matches("=(").count(), 2);

    let names = PermissionsPolicy::new().feature("camera), microphone=(", &["self"]);
    assert_eq!(names.to_header_value(), "cameramicrophone=(self)");
    assert_eq!(names.features().len(), 1);
}

#[test]
fn csp_directive_names_are_sanitized_and_empty_names_ignored() {
    let csp = Csp::new()
        .directive("script-src; evil", &["'self'"])
        .directive("  ;;;  ", &["'none'"])
        .directive("IMG-SRC", &["'self'", "https://example.com"]);
    assert_eq!(
        csp.to_header_value(),
        "script-srcevil 'self'; img-src 'self' https://example.com"
    );
    assert_eq!(csp.directives().len(), 2);
    assert_eq!(csp.to_string(), csp.to_header_value());
}
