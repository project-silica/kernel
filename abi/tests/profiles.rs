//! The direct physical map belongs to the kernel profile alone. Check the
//! compiler's interpretation, including the LLVM triple passed to codegen.
use std::process::Command;

#[test]
fn freestanding_profiles() {
    for arch in ["x86_64", "aarch64", "riscv64"] {
        let spec = format!("../targets/{arch}-silica.json");
        let print = |what: &str| {
            let result = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
                .args(["-Zunstable-options", "--target", &spec, "--print", what])
                .output()
                .unwrap();
            assert!(result.status.success(), "{arch}: {}", String::from_utf8_lossy(&result.stderr));
            String::from_utf8(result.stdout).unwrap()
        };
        let cfg = print("cfg");
        for fact in [
            "target_vendor=\"projectsilica\"",
            "target_os=\"silica\"",
            "target_env=\"kernel\"",
            "panic=\"abort\"",
            "target_pointer_width=\"64\"",
        ] {
            assert!(cfg.lines().any(|line| line == fact), "{arch} missing {fact}");
        }
        assert!(!cfg.lines().any(|line| line.starts_with("target_family=")));
        let json = print("target-spec-json");
        assert!(json.contains(&format!("\"llvm-target\": \"{arch}-projectsilica-silica\"")));
        if arch != "riscv64" {
            assert!(json.contains("\"disable-redzone\": true"));
            assert!(json.contains("\"rustc-abi\": \"softfloat\""));
        }
    }
}
