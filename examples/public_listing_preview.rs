//! Local-only, debug-only candidate for the three public listing pages.
//! No production server route, database, account or MCP implementation is linked
//! at the application level. Do not publish these drafts as legal documents.
#[cfg(debug_assertions)]
mod preview {
    use axum::{
        Router,
        body::Body,
        http::{HeaderMap, StatusCode, Uri, header},
        response::Response,
        routing::get,
    };

    const CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

    #[derive(Clone, Copy)]
    enum Locale {
        English,
        Chinese,
    }

    impl Locale {
        fn language(self) -> &'static str {
            match self {
                Self::English => "en",
                Self::Chinese => "zh-CN",
            }
        }

        fn choose(self, english: &'static str, chinese: &'static str) -> &'static str {
            match self {
                Self::English => english,
                Self::Chinese => chinese,
            }
        }
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Page {
        Privacy,
        Terms,
        Support,
    }

    const PAGES: [Page; 3] = [Page::Privacy, Page::Terms, Page::Support];

    impl Page {
        fn path(self) -> &'static str {
            match self {
                Self::Privacy => "/privacy",
                Self::Terms => "/terms",
                Self::Support => "/support",
            }
        }

        fn label(self, locale: Locale) -> &'static str {
            match self {
                Self::Privacy => locale.choose("Privacy", "隐私政策"),
                Self::Terms => locale.choose("Terms", "服务条款"),
                Self::Support => locale.choose("Support", "帮助与支持"),
            }
        }

        fn title(self, locale: Locale) -> &'static str {
            match self {
                Self::Privacy => locale.choose("Privacy policy", "隐私政策"),
                Self::Terms => locale.choose("Terms of service", "服务条款"),
                Self::Support => locale.choose("Help and support", "帮助与支持"),
            }
        }

        fn description(self, locale: Locale) -> &'static str {
            match self {
                Self::Privacy => locale.choose(
                    "How the service handles account, device and authorized operation data.",
                    "了解服务如何处理账户、设备及授权操作所需的数据。",
                ),
                Self::Terms => locale.choose(
                    "The proposed service scope, authorization and usage responsibilities.",
                    "了解拟定的服务范围、授权方式和使用责任。",
                ),
                Self::Support => locale.choose(
                    "Installation guides, troubleshooting and proposed support channels.",
                    "查看设备安装指南、故障排查以及拟采用的支持渠道。",
                ),
            }
        }

        fn content(self, locale: Locale) -> &'static str {
            match (self, locale) {
                (Self::Privacy, Locale::English) => {
                    include_str!("../web/public-listing-draft/privacy.en.html")
                }
                (Self::Privacy, Locale::Chinese) => {
                    include_str!("../web/public-listing-draft/privacy.zh-CN.html")
                }
                (Self::Terms, Locale::English) => {
                    include_str!("../web/public-listing-draft/terms.en.html")
                }
                (Self::Terms, Locale::Chinese) => {
                    include_str!("../web/public-listing-draft/terms.zh-CN.html")
                }
                (Self::Support, Locale::English) => {
                    include_str!("../web/public-listing-draft/support.en.html")
                }
                (Self::Support, Locale::Chinese) => {
                    include_str!("../web/public-listing-draft/support.zh-CN.html")
                }
            }
        }
    }

    // Only these two exact locale values are accepted. No caller-supplied
    // text, URL, host, or header is ever rendered or used to load a file.
    fn requested_locale(uri: &Uri, headers: &HeaderMap) -> Option<Locale> {
        match uri.query() {
            Some("lang=en") => Some(Locale::English),
            Some("lang=zh-CN") => Some(Locale::Chinese),
            Some(_) => None,
            None => {
                let first = headers
                    .get(header::ACCEPT_LANGUAGE)
                    .and_then(|value| value.to_str().ok())
                    .and_then(|value| value.split(',').next())
                    .and_then(|value| value.split(';').next())
                    .unwrap_or_default()
                    .trim()
                    .to_ascii_lowercase();
                if first == "zh" || first.starts_with("zh-") {
                    Some(Locale::Chinese)
                } else {
                    Some(Locale::English)
                }
            }
        }
    }

    fn asset(mime: &'static str, body: impl Into<Body>, locale: Option<Locale>) -> Response {
        let mut response = Response::builder()
            .header(header::CONTENT_TYPE, mime)
            .header(header::CACHE_CONTROL, "no-store")
            .header(header::CONTENT_SECURITY_POLICY, CSP)
            .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
            .header("Referrer-Policy", "no-referrer")
            .header("X-Robots-Tag", "noindex, nofollow, noarchive")
            .header("X-Frame-Options", "DENY");
        if let Some(locale) = locale {
            response = response
                .header(header::CONTENT_LANGUAGE, locale.language())
                .header(header::VARY, "Accept-Language");
        }
        response.body(body.into()).expect("static headers")
    }

    fn render(page: Page, locale: Locale) -> String {
        let language = locale.language();
        let nav = PAGES
            .iter()
            .map(|item| {
                let selected = if *item == page {
                    r#" aria-current="page""#
                } else {
                    ""
                };
                format!(
                    r#"<a href="{}?lang={language}"{selected}>{}</a>"#,
                    item.path(),
                    item.label(locale)
                )
            })
            .collect::<Vec<_>>()
            .join("\n");
        let langs = [
            (Locale::English, "EN", "English"),
            (Locale::Chinese, "简中", "简体中文"),
        ]
        .iter()
        .map(|(item, label, name)| {
            let current = if language == item.language() {
                r#" aria-current="true""#
            } else {
                ""
            };
            format!(
                r#"<a href="{}?lang={}" lang="{}" aria-label="{name}"{current}>{label}</a>"#,
                page.path(),
                item.language(),
                item.language()
            )
        })
        .collect::<Vec<_>>()
        .join("\n");
        let title = page.title(locale);
        let description = page.description(locale);
        let body = page.content(locale);
        let nav_label = locale.choose("Documents", "文档导航");
        let lang_label = locale.choose("Language", "语言");
        let draft = locale.choose("DRAFT · NOT PUBLISHED", "草稿 · 尚未生效");
        let draft_note = locale.choose(
            "Local preview only. Publisher identity, private contacts, providers, regions, retention and publication terms remain to be confirmed. This is not an approved public listing or operative legal policy.",
            "仅供本地预览。运营者身份、私密联系方式、供应商及地区、留存期限与发布条款尚待确认；本稿不是已审核的公开插件说明或已生效的法律政策。",
        );
        let footer = locale.choose(
            "AI Commander · Independent project · Individual developer publication draft",
            "AI Commander · 独立项目 · 个人开发者发布草稿",
        );
        let agent = locale.choose("Agent source", "Agent 源码");
        let cloud = locale.choose("Cloud source", "Cloud 源码");
        format!(
            r#"<!doctype html>
<html lang="{language}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="robots" content="noindex,nofollow,noarchive">
<title>{title} · AI Commander</title>
<link rel="icon" href="/assets/commander-icon.svg" type="image/svg+xml">
<script src="/assets/theme-init.js"></script>
<link rel="stylesheet" href="/assets/public-listing-draft.css">
</head>
<body>
<header class="site-header">
<div class="header-inner">
<div class="brand"><img src="/assets/commander-icon.svg" alt="">AI Commander</div>
<nav class="site-nav" aria-label="{nav_label}">{nav}</nav>
<nav class="language-nav" aria-label="{lang_label}">{langs}</nav>
</div>
</header>
<main class="page" id="main">
<aside class="draft-notice" aria-label="{draft}"><strong>{draft}</strong><p>{draft_note}</p></aside>
<header class="page-intro"><h1>{title}</h1><p>{description}</p></header>
<article class="article">{body}</article>
<div class="source-links"><a href="https://github.com/hctty27/ai-commander">{agent}</a><a href="https://github.com/hctty27/ai-commander-cloud">{cloud}</a></div>
<footer class="site-footer"><p>{footer}</p></footer>
</main>
</body>
</html>
"#
        )
    }

    async fn document(uri: Uri, headers: HeaderMap) -> Response {
        let page = match uri.path() {
            "/privacy" => Page::Privacy,
            "/terms" => Page::Terms,
            "/support" => Page::Support,
            _ => unreachable!("fixed routes"),
        };
        let Some(locale) = requested_locale(&uri, &headers) else {
            let mut response = asset("text/plain; charset=utf-8", "Invalid language", None);
            *response.status_mut() = StatusCode::BAD_REQUEST;
            return response;
        };
        asset(
            "text/html; charset=utf-8",
            render(page, locale),
            Some(locale),
        )
    }

    async fn css() -> Response {
        asset(
            "text/css; charset=utf-8",
            include_str!("../web/public-listing-draft/public.css"),
            None,
        )
    }

    async fn icon() -> Response {
        asset(
            "image/svg+xml",
            include_str!("../assets/ai-commander.svg"),
            None,
        )
    }

    async fn theme() -> Response {
        asset(
            "text/javascript; charset=utf-8",
            include_str!("../web/theme-init.js"),
            None,
        )
    }

    pub(super) fn router() -> Router {
        Router::new()
            .route("/privacy", get(document))
            .route("/terms", get(document))
            .route("/support", get(document))
            .route("/assets/public-listing-draft.css", get(css))
            .route("/assets/commander-icon.svg", get(icon))
            .route("/assets/theme-init.js", get(theme))
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use axum::http::Request;
        use http_body_util::BodyExt;
        use tower::ServiceExt;

        #[tokio::test]
        async fn anonymous_pages_exact_locales_no_cache_and_no_index() {
            for page in PAGES {
                for (locale, marker) in [
                    ("en", "DRAFT · NOT PUBLISHED"),
                    ("zh-CN", "草稿 · 尚未生效"),
                ] {
                    let response = router()
                        .oneshot(
                            Request::builder()
                                .uri(format!("{}?lang={locale}", page.path()))
                                .body(Body::empty())
                                .unwrap(),
                        )
                        .await
                        .unwrap();
                    assert_eq!(response.status(), StatusCode::OK);
                    assert_eq!(response.headers()["cache-control"], "no-store");
                    assert_eq!(
                        response.headers()["x-robots-tag"],
                        "noindex, nofollow, noarchive"
                    );
                    assert_eq!(response.headers()["content-language"], locale);
                    let body = response.into_body().collect().await.unwrap().to_bytes();
                    let html = std::str::from_utf8(&body).unwrap();
                    assert!(html.contains(&format!(r#"<html lang="{locale}">"#)));
                    assert!(html.contains(marker));
                    assert!(!html.contains("http://"));
                }
            }
        }

        #[tokio::test]
        async fn no_mcp_no_auth_no_arbitrary_path_or_language() {
            for (method, path, expected) in [
                ("GET", "/mcp", StatusCode::NOT_FOUND),
                ("GET", "/admin/session", StatusCode::NOT_FOUND),
                ("GET", "/assets/unknown", StatusCode::NOT_FOUND),
                ("GET", "/privacy?lang=%3Cscript%3E", StatusCode::BAD_REQUEST),
                ("POST", "/terms", StatusCode::METHOD_NOT_ALLOWED),
            ] {
                let response = router()
                    .oneshot(
                        Request::builder()
                            .method(method)
                            .uri(path)
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                assert_eq!(response.status(), expected);
            }
        }
    }
}

#[cfg(debug_assertions)]
#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let address: std::net::SocketAddr = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "127.0.0.1:8769".into())
        .parse()?;
    anyhow::ensure!(
        address.ip().is_loopback() && std::env::args().count() <= 2,
        "public listing draft accepts only an explicit loopback socket"
    );
    let listener = tokio::net::TcpListener::bind(address).await?;
    println!(
        "Public listing draft preview: http://{}",
        listener.local_addr()?
    );
    axum::serve(listener, preview::router()).await?;
    Ok(())
}

#[cfg(not(debug_assertions))]
fn main() {
    eprintln!("Public listing draft preview is disabled in release builds.");
    std::process::exit(2);
}
