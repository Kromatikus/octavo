// Build script for the CUDA backend (`--features cuda`).
//
// Compiles n6/gpu/octavo_n6.cu to a cubin and links cudart. The arch defaults
// to sm_120 (RTX 5090); override with OCTAVO_CUDA_ARCH=sm_86 etc. If nvcc is
// not on PATH (Windows dev box, CI without CUDA), emits an empty cubin so the
// crate still builds: `Backend::Cuda` then reports unavailable and falls back
// to portable, exactly like a missing device.

use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let src = manifest.join("gpu").join("octavo_n6.cu");
    let cubin = out_dir.join("octavo_n6.cubin");
    println!("cargo:rerun-if-changed={}", src.display());
    println!("cargo:rerun-if-env-changed=OCTAVO_CUDA_ARCH");
    println!("cargo:rerun-if-env-changed=CUDA_HOME");

    let arch = env::var("OCTAVO_CUDA_ARCH").unwrap_or_else(|_| "sm_120".to_string());

    let nvcc = match env::var("CUDA_HOME") {
        Ok(h) => {
            let p = PathBuf::from(h).join("bin").join("nvcc");
            if p.exists() {
                p
            } else {
                PathBuf::from("nvcc")
            }
        }
        Err(_) => PathBuf::from("nvcc"),
    };

    let built = Command::new(&nvcc)
        .args([
            "-cubin",
            "-arch",
            &arch,
            "-O3",
            "-std=c++17",
            "--use_fast_math",
            "-o",
        ])
        .arg(&cubin)
        .arg(&src)
        .status()
        .map(|s| s.success())
        .unwrap_or(false);

    let cuda_on = env::var("CARGO_FEATURE_CUDA").is_ok();
    if cuda_on {
        if built {
            // CUDA lib dir for the linker when nvcc came from CUDA_HOME.
            if let Ok(home) = env::var("CUDA_HOME") {
                println!("cargo:rustc-link-search=native={}/lib64", home);
                println!("cargo:rustc-link-search=native={}/lib", home);
                println!("cargo:rustc-link-search=native={}/lib/x64", home);
                println!(
                    "cargo:rustc-link-search=native={}/targets/x86_64-linux/lib",
                    home
                );
                println!(
                    "cargo:rustc-link-search=native={}/targets/x86_64-linux/lib/stubs",
                    home
                );
            }
            // libcuda.so (driver API) usually lives outside the CUDA dir.
            println!("cargo:rustc-link-search=native=/usr/lib64");
            println!("cargo:rustc-link-search=native=/usr/lib/x86_64-linux-gnu");
            println!("cargo:rustc-link-lib=cudart");
            println!("cargo:rustc-link-lib=cuda");
        } else {
            // No nvcc / compile failed: empty cubin -> module load fails -> Cuda
            // unavailable. Still link cudart (the FFI decls need it).
            let _ = fs::write(&cubin, b"");
            println!("cargo:rustc-link-lib=cudart");
            println!("cargo:rustc-link-lib=cuda");
        }
    }
}
