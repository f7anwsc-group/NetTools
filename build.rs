use flate2::write::GzEncoder;
use flate2::Compression;
use std::env;
use std::fs;
use std::io::Write;
use std::path::PathBuf;

const FILES: &[&str] = &[
    "index.html",
    "styles.css",
    "app.js",
    "sound.js",
    "diag.js",
    "cap.js",
    "capui.js",
    "net.js",
    "integrations.js",
    "sw.js",
    "manifest.webmanifest",
    "icons/icon.svg",
    "icons/icon-192.png",
    "icons/icon-512.png",
    "icons/apple-touch-icon.png",
];

fn mime(path: &str) -> &'static str {
    if path.ends_with(".html") {
        "text/html; charset=utf-8"
    } else if path.ends_with(".js") {
        "application/javascript; charset=utf-8"
    } else if path.ends_with(".css") {
        "text/css; charset=utf-8"
    } else if path.ends_with(".webmanifest") {
        "application/manifest+json; charset=utf-8"
    } else if path.ends_with(".svg") {
        "image/svg+xml"
    } else if path.ends_with(".png") {
        "image/png"
    } else {
        "application/octet-stream"
    }
}

fn fnv1a(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

fn main() {
    let out = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let gz_dir = out.join("assets");
    fs::create_dir_all(&gz_dir).expect("create OUT_DIR/assets");

    let web = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR")).join("web");
    println!("cargo:rerun-if-changed=web");
    println!("cargo:rerun-if-changed=build.rs");

    let mut code = String::new();
    code.push_str("pub struct Asset {\n");
    code.push_str("    pub path: &'static str,\n");
    code.push_str("    pub mime: &'static str,\n");
    code.push_str("    pub etag: &'static str,\n");
    code.push_str("    pub raw: &'static [u8],\n");
    code.push_str("    pub gz: &'static [u8],\n");
    code.push_str("}\n");
    code.push_str("pub static ASSETS: &[Asset] = &[\n");

    for file in FILES {
        let src = web.join(file);
        println!("cargo:rerun-if-changed=web/{}", file);
        let data = fs::read(&src).unwrap_or_else(|e| panic!("cannot read {}: {}", src.display(), e));

        let etag = format!("nt-{:016x}", fnv1a(&data));

        let gz_name = format!("{}.gz", file.replace('/', "_"));
        let mut enc = GzEncoder::new(Vec::new(), Compression::best());
        enc.write_all(&data).expect("gzip");
        let gz = enc.finish().expect("gzip finish");
        fs::write(gz_dir.join(&gz_name), &gz).expect("write gz");

        code.push_str(&format!(
            "    Asset {{ path: {file:?}, mime: {mime:?}, etag: \"\\\"{etag}\\\"\", raw: include_bytes!(concat!(env!(\"CARGO_MANIFEST_DIR\"), \"/web/{file}\")), gz: include_bytes!(concat!(env!(\"OUT_DIR\"), \"/assets/{gz_name}\")) }},\n",
            file = *file,
            mime = mime(file),
            etag = etag,
            gz_name = gz_name,
        ));
    }
    code.push_str("];\n");

    fs::write(out.join("assets.rs"), code).expect("write assets.rs");
}
