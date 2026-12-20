use std::env;

fn main() {
    let conda = env::var("CONDA_PREFIX")
        .expect("CONDA_PREFIX must be set — build via `pixi run cargo-build`");

    let dst = cmake::Config::new("../../vendor/flatter")
        .define("CMAKE_BUILD_TYPE", "Release")
        .define("CMAKE_PREFIX_PATH", &conda)
        .define("CMAKE_POSITION_INDEPENDENT_CODE", "ON")
        .cflag(format!("-I{conda}/include"))
        .cxxflag(format!("-I{conda}/include"))
        .cxxflag(format!("-I{conda}/include/eigen3"))
        .build();

    cxx_build::bridge("src/lib.rs")
        .file("src/shim.cc")
        .std("c++17")
        .include("include")
        .include(format!("{}/include", dst.display()))
        .include(format!("{conda}/include"))
        .include(format!("{conda}/include/eigen3"))
        .compile("lattice_ffi_shim");

    println!("cargo:rustc-link-search=native={}/lib", dst.display());
    println!("cargo:rustc-link-search=native={}/lib64", dst.display());
    println!("cargo:rustc-link-search=native={conda}/lib");
    println!("cargo:rustc-link-lib=dylib=flatter");
    println!("cargo:rustc-link-lib=dylib=fplll");
    println!("cargo:rustc-link-lib=dylib=mpfr");
    println!("cargo:rustc-link-lib=dylib=gmp");
    println!("cargo:rustc-link-lib=dylib=openblas");
    println!("cargo:rustc-link-lib=dylib=gomp");
    println!("cargo:rustc-link-arg=-Wl,-rpath,{}/lib", dst.display());
    println!("cargo:rustc-link-arg=-Wl,-rpath,{conda}/lib");

    println!("cargo:lib_dir={}/lib", dst.display());

    println!("cargo:rerun-if-changed=src/shim.cc");
    println!("cargo:rerun-if-changed=include/shim.h");
    println!("cargo:rerun-if-changed=src/lib.rs");
    println!("cargo:rerun-if-env-changed=CONDA_PREFIX");
}
