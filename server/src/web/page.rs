//! The control page itself (doc 63 §3.4, §3.12): files made by `web/build.sh`, compiled in.
//! They hold no data and need no session. `build.rs` checks them against their manifest.
//!
//! A browser may keep them but asks each time whether they are still good (doc 71 §5.2), so a new
//! server means the new page at once, never old and new files mixed. They are compressed: they are
//! the same for everybody and hold no secret, so their length tells nothing. What depends on the
//! user (`/web/api/*`) is neither kept nor compressed.
//!
//! 控制页文件，由 `web/build.sh` 生成并编入程序，不含数据，不需要登录。`build.rs` 按清单核对。
//! 浏览器可以保存，但每次都要问是否仍有效（设计 71 §5.2），所以服务端一升级就是新页面，不会新旧混
//! 用。这些文件对所有人都一样，也没有机密，压缩后的长度不会泄露什么；随用户变化的内容
//! （`/web/api/*`）既不保存也不压缩。

use axum::{
    body::Full,
    extract::Path,
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Redirect, Response},
};
use sodiumoxide::crypto::hash::sha256;
use std::{io::Write, sync::OnceLock};

/// Name, content type, content of every file of the page, written by `build.rs`.
const FILES: &[(&str, &str, &[u8])] = include!(concat!(env!("OUT_DIR"), "/page_files.rs"));

/// What the page may do: run its own scripts and its own WebAssembly, talk to this server, and
/// draw images it made itself (the remote cursor), be put on a home screen. Nothing from anywhere else, no inline script,
/// no markup made from text (`trusted-types 'none'`), in nobody's frame.
///
/// 页面只能运行自己的脚本和 WebAssembly，只能连本服务器，只能显示自己生成的图片（远端光标），可以添加到主屏幕。不加载
/// 任何外部资源，不允许内联脚本，不允许把文字当标记插入，也不能被嵌入别的网页。
pub(super) fn csp(origin: &str) -> String {
    // `'self'` does not cover `wss:` in every browser.
    let ws = origin.replacen("https://", "wss://", 1);
    format!(
        "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; \
         img-src 'self' data:; connect-src 'self' {ws}; frame-ancestors 'none'; base-uri 'none'; \
         form-action 'none'; manifest-src 'self'; require-trusted-types-for 'script'; trusted-types 'none'"
    )
}

/// Powers of the browser the page has no use for, and the few it has.
const POLICY: &str = "camera=(), microphone=(), geolocation=(), display-capture=(), payment=(), \
                      usb=(), serial=(), hid=(), bluetooth=(), midi=(), \
                      fullscreen=(self), clipboard-read=(), clipboard-write=(self)";

/// A file as it is sent, made when it is first asked for.
struct Ready {
    /// Of the plain and of the compressed form.
    tags: [HeaderValue; 2],
    /// `None` when that saves nothing, as with pictures.
    gzip: Option<Vec<u8>>,
}

fn ready(at: usize) -> &'static Ready {
    static READY: OnceLock<Vec<OnceLock<Ready>>> = OnceLock::new();
    let all = READY.get_or_init(|| FILES.iter().map(|_| OnceLock::new()).collect());
    all[at].get_or_init(|| {
        let data = FILES[at].2;
        let hex: String = sha256::hash(data).0[..16]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let tag = |end: &str| {
            HeaderValue::try_from(format!("\"{hex}{end}\"")).expect("hexadecimal digits")
        };
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
        let gzip = gz.write_all(data).and_then(|()| gz.finish()).ok();
        Ready {
            tags: [tag(""), tag("-gz")],
            gzip: gzip.filter(|z| z.len() < data.len()),
        }
    })
}

/// The entries of a list in a header, which may come in several lines.
fn listed(headers: &HeaderMap, name: header::HeaderName) -> impl Iterator<Item = &str> {
    headers
        .get_all(name)
        .into_iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(str::trim)
}

/// Whether the browser takes gzip. Named with a weight of 0, or not at all: no. A weight that
/// cannot be read counts as 0.
fn takes_gzip(headers: &HeaderMap) -> bool {
    let weight = |what: &str| {
        listed(headers, header::ACCEPT_ENCODING).find_map(|e| {
            let (name, more) = e.split_once(';').unwrap_or((e, ""));
            if !name.trim().eq_ignore_ascii_case(what) {
                return None;
            }
            let q = more.trim();
            let q = q.strip_prefix("q=").or(q.strip_prefix("Q=")).unwrap_or(q);
            Some(if q.is_empty() {
                1.0
            } else {
                q.trim().parse::<f32>().unwrap_or(0.0)
            })
        })
    };
    weight("gzip").or(weight("*")).is_some_and(|q| q > 0.0)
}

/// Whether the browser already has what `tag` names.
fn has(headers: &HeaderMap, tag: &HeaderValue) -> bool {
    listed(headers, header::IF_NONE_MATCH)
        .any(|t| t == "*" || t.strip_prefix("W/").unwrap_or(t).as_bytes() == tag.as_bytes())
}

/// One file, or "unchanged" with the same headers: the browser takes them over for its copy, so a
/// policy changed by the settings reaches it too.
///
/// 返回一个文件；没有变化时答 304，但头部照样齐全：浏览器会用新头更新已存的副本，设置改变引起的策略
/// 变化也就能送到。
fn file(name: &str, asked: &HeaderMap) -> Response {
    let Some(at) = FILES.iter().position(|(n, _, _)| *n == name) else {
        return (StatusCode::NOT_FOUND, "not found").into_response();
    };
    let (_, mime, data) = FILES[at];
    let ready = ready(at);
    let gzip = ready.gzip.as_deref().filter(|_| takes_gzip(asked));
    let tag = &ready.tags[usize::from(gzip.is_some())];
    let body = gzip.unwrap_or(data);
    let mut r = if has(asked, tag) {
        StatusCode::NOT_MODIFIED.into_response()
    } else {
        let mut r = Response::new(axum::body::boxed(Full::from(body)));
        let h = r.headers_mut();
        h.insert(header::CONTENT_TYPE, HeaderValue::from_static(mime));
        if gzip.is_some() {
            h.insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
        }
        r
    };
    let h = r.headers_mut();
    h.insert(header::ETAG, tag.clone());
    for (k, v) in [
        ("cache-control", "no-cache"),
        ("vary", "accept-encoding"),
        ("permissions-policy", POLICY),
        ("cross-origin-opener-policy", "same-origin"),
        ("cross-origin-resource-policy", "same-origin"),
    ] {
        h.insert(k, HeaderValue::from_static(v));
    }
    let csp = crate::switches::web_origin().and_then(|o| HeaderValue::try_from(csp(&o)).ok());
    if let Some(v) = csp {
        h.insert(header::CONTENT_SECURITY_POLICY, v);
    }
    r
}

/// The files name each other relative to `/web/`, so the slash matters.
pub(super) async fn to_index() -> Redirect {
    Redirect::permanent("/web/")
}

pub(super) async fn index(asked: HeaderMap) -> Response {
    file("index.html", &asked)
}

pub(super) async fn asset(Path(name): Path<String>, asked: HeaderMap) -> Response {
    file(&name, &asked)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn asked(pairs: &[(header::HeaderName, &'static str)]) -> HeaderMap {
        pairs
            .iter()
            .map(|(k, v)| (k.clone(), HeaderValue::from_static(v)))
            .collect()
    }

    fn text(name: &str) -> &'static str {
        let f = FILES.iter().find(|(n, _, _)| *n == name);
        std::str::from_utf8(f.expect(name).2).unwrap()
    }

    #[test]
    fn every_file_is_served_and_has_no_foreign_address() {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/src/web/page");
        for e in std::fs::read_dir(dir).unwrap() {
            let name = e.unwrap().file_name().into_string().unwrap();
            let served = file(&name, &HeaderMap::new()).status() == StatusCode::OK;
            assert_eq!(served, name != "manifest.json", "{name}");
        }
        let binary = |n: &str| n.ends_with(".wasm") || n.ends_with(".png");
        for (name, _, _) in FILES.iter().filter(|(n, _, _)| !binary(n)) {
            let text = text(name).replace("http://www.w3.org/2000/svg", "");
            assert!(
                !text.contains("http:") && !text.contains("https:"),
                "{name}"
            );
            // The policy would stop these; they should not be tried either.
            for bad in [
                "innerHTML",
                "outerHTML",
                "insertAdjacentHTML",
                "document.write",
                "onclick=\"",
            ] {
                assert!(!text.contains(bad), "{name}: {bad}");
            }
        }
    }

    /// Every file the page names is there: scripts, style, icons, those of the web app manifest.
    /// One left out of `web/page` would else be noticed in the browser only.
    ///
    /// 页面提到的文件都在：脚本、样式、图标，以及应用清单里的图标。漏放的文件否则要到浏览器里才发现。
    #[test]
    fn every_file_the_page_names_is_there() {
        // What follows `before`, up to the closing quote.
        fn named<'a>(text: &'a str, before: &str, quote: char) -> Vec<&'a str> {
            let before = format!("{before}{quote}");
            text.split(&before)
                .skip(1)
                .filter_map(|s| s.split(quote).next())
                .collect()
        }
        let mut all = Vec::new();
        for (name, _, _) in FILES {
            let kind = name.rsplit('.').next().unwrap();
            match kind {
                "html" => {
                    let of = |b| named(text(name), b, '"');
                    all.extend(of(" src=").into_iter().chain(of(" href=")));
                }
                "js" => {
                    for q in ['\'', '"'] {
                        for before in ["from ", "import ", "import("] {
                            let found = named(text(name), before, q);
                            all.extend(found.iter().filter_map(|n| n.strip_prefix("./")));
                        }
                    }
                }
                "webmanifest" => {
                    let v: serde_json::Value = serde_json::from_str(text(name)).unwrap();
                    let icons = v["icons"].as_array().expect("icons");
                    let src = |i: &serde_json::Value| i["src"].as_str().unwrap().to_owned();
                    for n in icons.iter().map(src) {
                        let n = n.trim_start_matches("./").trim_start_matches("/web/");
                        assert!(FILES.iter().any(|f| f.0 == n), "{name} names {n}");
                    }
                }
                _ => {}
            }
        }
        assert!(all.contains(&"app.js") && all.contains(&"remote.js"));
        for n in all {
            let n = n.trim_start_matches("./").trim_start_matches("/web/");
            assert!(
                n.is_empty() || n.starts_with('#') || FILES.iter().any(|f| f.0 == n),
                "the page names {n}, which is not among its files"
            );
        }
    }

    #[test]
    fn both_forms_are_the_same_file() {
        for (at, (name, mime, data)) in FILES.iter().enumerate() {
            let Some(z) = &ready(at).gzip else {
                assert_eq!(*mime, "image/png", "{name} does not get smaller");
                continue;
            };
            let mut back = Vec::new();
            std::io::Read::read_to_end(&mut flate2::read::GzDecoder::new(&z[..]), &mut back)
                .unwrap();
            assert!(back == *data, "{name}");
        }
        let mut tags: Vec<_> = (0..FILES.len()).flat_map(|i| &ready(i).tags).collect();
        tags.sort_by_key(|t| t.as_bytes());
        tags.dedup();
        assert_eq!(tags.len(), FILES.len() * 2);
    }

    #[test]
    fn who_takes_gzip() {
        for (v, want) in [
            ("gzip", true),
            ("gzip, deflate, br, zstd", true),
            ("br;q=1.0, GZIP;q=0.5", true),
            ("*", true),
            ("gzip;q=0", false),
            ("gzip; q=0.000", false),
            ("gzip;q=0, *", false),
            ("*;q=0", false),
            ("gzip;q=x", false),
            ("br", false),
            ("x-gzipped", false),
            ("", false),
        ] {
            let h = asked(&[(header::ACCEPT_ENCODING, v)]);
            assert_eq!(takes_gzip(&h), want, "{v:?}");
        }
        assert!(!takes_gzip(&HeaderMap::new()));
    }
}
