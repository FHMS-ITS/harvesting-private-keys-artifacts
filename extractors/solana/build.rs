fn main() -> Result<(), Box<dyn std::error::Error>> {
    tonic_build::configure()
        .build_server(false)
        .build_client(true)
        .compile_protos(&["proto/old-faithful.proto"], &["proto"])?;

    println!("cargo:rerun-if-changed=proto/old-faithful.proto");
    Ok(())
}
