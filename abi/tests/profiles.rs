//! The direct physical map belongs to the kernel profile alone. Check the
//! compiler's interpretation, including the LLVM triple passed to codegen.
use std::process::Command;

#[test]
fn freestanding_profiles() {
    let mut profiles =
        std::collections::BTreeSet::from(["amd64-silica", "amd64-silica-user", "aarch64-silica", "aarch64-silica-user", "riscv64-silica"]);
    for entry in std::fs::read_dir("../targets").unwrap() {
        let spec = entry.unwrap().path();
        if spec.extension().is_none_or(|ext| ext != "json") {
            continue;
        }
        let name = spec.file_stem().unwrap().to_str().unwrap();
        assert!(profiles.remove(name), "unregistered profile {name}");
        let (arch, profile) = name.split_once('-').unwrap();
        let print = |what: &str| {
            let result = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
                .args(["-Zunstable-options", "--target"])
                .arg(&spec)
                .args(["--print", what])
                .output()
                .unwrap();
            assert!(result.status.success(), "{arch}: {}", String::from_utf8_lossy(&result.stderr));
            String::from_utf8(result.stdout).unwrap()
        };
        let cfg = print("cfg");
        for fact in [
            "target_vendor=\"projectsilica\"",
            "target_os=\"silica\"",
            if profile == "silica" { "target_env=\"kernel\"" } else { "target_env=\"\"" },
            "panic=\"abort\"",
            "target_pointer_width=\"64\"",
        ] {
            assert!(cfg.lines().any(|line| line == fact), "{arch} missing {fact}");
        }
        assert!(!cfg.lines().any(|line| line.starts_with("target_family=")));
        let json = print("target-spec-json");
        assert!(json.contains(&format!("\"llvm-target\": \"{arch}-projectsilica-silica\"")));
        if profile == "silica" && arch != "riscv64" {
            assert!(json.contains("\"disable-redzone\": true"));
            assert!(json.contains("\"rustc-abi\": \"softfloat\""));
        }
    }
    assert!(profiles.is_empty(), "missing profiles {profiles:?}");
}
