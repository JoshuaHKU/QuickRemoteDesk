//! Version file, and a check of the browser page (doc 63 §3.12).

use hbb_common::{serde_json::Value, sha2::Digest};
use std::{collections::BTreeMap, fs, path::Path};

/// The page is compiled in, but made elsewhere (`web/build.sh`), so a file that was changed,
/// added or lost on the way stops the build.
///
/// 控制页编入程序，但在别处（`web/build.sh`）生成；途中有文件被改、多了或丢了，就停止编译。
fn check_page(dir: &Path) -> Vec<String> {
    println!("cargo:rerun-if-changed={}", dir.display());
    let text = fs::read_to_string(dir.join("manifest.json")).expect("the page's manifest");
    let manifest: Value = hbb_common::serde_json::from_str(&text).expect("the page's manifest");
    let named: BTreeMap<String, String> = manifest["files"]
        .as_object()
        .expect("files in the page's manifest")
        .iter()
        .map(|(k, v)| (k.clone(), v.as_str().unwrap_or_default().to_owned()))
        .collect();
    let found: BTreeMap<String, String> = fs::read_dir(dir)
        .expect("the page's directory")
        .map(|e| e.expect("the page's directory"))
        .filter(|e| e.file_name() != "manifest.json")
        .map(|e| {
            let data = fs::read(e.path()).expect("a file of the page");
            let sum = hbb_common::sha2::Sha256::digest(data);
            let hex = sum.iter().map(|b| format!("{b:02x}")).collect();
            (e.file_name().to_string_lossy().into_owned(), hex)
        })
        .collect();
    assert_eq!(
        named,
        found,
        "{} does not match its manifest: run web/build.sh again",
        dir.display()
    );
    found.into_keys().collect()
}

/// Writes the table of the page's files for `web/page.rs`: whatever the manifest names is
/// compiled in, so a new file cannot be forgotten. One of an unknown kind stops the build.
///
/// 为 `web/page.rs` 生成页面文件表：清单里有的全部编入，新增文件不会漏。类型未知就停止编译。
fn list_page(dir: &Path, names: &[String]) {
    let root = std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR");
    let mut out = String::from("&[\n");
    for name in names {
        let mime = match name.rsplit('.').next().unwrap_or_default() {
            "html" => "text/html; charset=utf-8",
            "css" => "text/css; charset=utf-8",
            "js" => "text/javascript; charset=utf-8",
            "wasm" => "application/wasm",
            "svg" => "image/svg+xml",
            "png" => "image/png",
            "webmanifest" => "application/manifest+json",
            _ => panic!("{name}: say in server/build.rs what content type it has"),
        };
        let path = Path::new(&root).join(dir).join(name);
        out += &format!("    ({name:?}, {mime:?}, include_bytes!({path:?})),\n");
    }
    out += "]\n";
    let to = std::env::var("OUT_DIR").expect("OUT_DIR");
    fs::write(Path::new(&to).join("page_files.rs"), out).expect("the list of the page's files");
}

fn main() {
    let page = Path::new("src/web/page");
    list_page(page, &check_page(page));
    // One test runs the client's registration code against the server's. Only with the whole
    // repository at hand: releases are built from this directory alone.
    // 有一个测试让客户端的登记代码与服务端对接。整个仓库都在时才编译它：发布包只用本目录编译。
    let client = "../client/src/qrd_reg_state.rs";
    println!("cargo:rerun-if-changed={client}");
    println!("cargo:rustc-check-cfg=cfg(qrd_client_src)");
    if Path::new(client).exists() {
        println!("cargo:rustc-cfg=qrd_client_src");
    }
    // `gen_version` names files too, and naming any switches off cargo's own rule.
    println!("cargo:rerun-if-changed=build.rs");
    hbb_common::gen_version();
}
