fn main() {
    let arch = std::env::var("CARGO_CFG_TARGET_ARCH").unwrap();
    let arch = match arch.as_str() {
        "x86_64" => "amd64",
        other => other,
    };
    let dir = std::env::var("CARGO_MANIFEST_DIR").unwrap();
    let script = format!("{dir}/arch/{arch}/link.ld");
    println!("cargo:rerun-if-changed={script}");
    if arch == "aarch64" {
        for arg in ["-pie", "--no-dynamic-linker", "-ztext", "-zmax-page-size=4096", "--fix-cortex-a53-843419"] {
            println!("cargo:rustc-link-arg-bin=kernel={arg}");
        }
    }
    if std::path::Path::new(&script).exists() {
        println!("cargo:rustc-link-arg-bin=kernel=-T{script}");
    }
}
