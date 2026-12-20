use std::env;

fn main() {
    let lib_dir = env::var("DEP_FLATTER_LIB_DIR").expect(
        "DEP_FLATTER_LIB_DIR must be set by the lattice-ffi build script (links = \"flatter\")",
    );
    println!("cargo:rustc-link-arg=-Wl,-rpath,{lib_dir}");
    println!("cargo:rerun-if-env-changed=DEP_FLATTER_LIB_DIR");
}
