#[cfg(target_os = "linux")]
fn main() {
    use std::env;
    use std::ffi::OsStr;
    use std::path::{Path, PathBuf};
    use std::process::Command;

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let bpf_dir = manifest_dir.join("bpf");
    let bpf_src = bpf_dir.join("tls_xray.bpf.c");
    let skel_out = out_dir.join("tls_xray.skel.rs");

    println!("cargo:rerun-if-changed={}", bpf_src.display());
    println!(
        "cargo:rerun-if-changed={}",
        bpf_dir.join("tls_xray.h").display()
    );
    println!("cargo:rerun-if-env-changed=TLS_XRAY_VMLINUX_H");

    // Generate vmlinux.h into OUT_DIR from host BTF if not explicitly provided.
    let vmlinux_out = out_dir.join("vmlinux.h");
    if let Some(custom) = env::var("TLS_XRAY_VMLINUX_H")
        .ok()
        .filter(|v| !v.is_empty())
    {
        std::fs::copy(&custom, &vmlinux_out)
            .unwrap_or_else(|e| panic!("failed to copy TLS_XRAY_VMLINUX_H ({custom}): {e}"));
    } else if Path::new("/sys/kernel/btf/vmlinux").exists() {
        let status = Command::new("bpftool")
            .args([
                "btf",
                "dump",
                "file",
                "/sys/kernel/btf/vmlinux",
                "format",
                "c",
            ])
            .output()
            .expect("failed to execute bpftool; ensure bpftool is installed in PATH");
        assert!(
            status.status.success(),
            "bpftool btf dump failed: {}",
            String::from_utf8_lossy(&status.stderr)
        );
        std::fs::write(&vmlinux_out, &status.stdout).expect("write vmlinux.h");
    } else {
        panic!("Neither /sys/kernel/btf/vmlinux nor TLS_XRAY_VMLINUX_H is available");
    }

    let target_arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_else(|_| "x86_64".to_string());
    let arch = match target_arch.as_str() {
        "x86_64" => "x86",
        "aarch64" => "arm64",
        other => other,
    };
    let arch_define = format!("-D__TARGET_ARCH_{arch}");

    libbpf_cargo::SkeletonBuilder::new()
        .source(&bpf_src)
        .clang_args([
            OsStr::new("-I"),
            out_dir.as_os_str(),
            OsStr::new("-I"),
            bpf_dir.as_os_str(),
            OsStr::new(&arch_define),
            OsStr::new("-mcpu=v3"),
            OsStr::new("-O2"),
            OsStr::new("-Wall"),
            OsStr::new("-Wno-unused-value"),
            OsStr::new("-Wno-pointer-sign"),
            OsStr::new("-Wno-compare-distinct-pointer-types"),
        ])
        .build_and_generate(&skel_out)
        .expect("libbpf-cargo SkeletonBuilder failed");
}

#[cfg(not(target_os = "linux"))]
fn main() {
    // Non-Linux host: userspace protocol/X.509/CBOM crates still build & test cleanly.
}
