fn main() -> Result<(), Box<dyn std::error::Error>> {
    let protoc = protoc_bin_vendored::protoc_bin_path()?;
    std::env::set_var("PROTOC", protoc.as_os_str());

    let proto_root = "../../schemas";
    let proto_files = [
        "../../schemas/biased_nonces/v1/types.proto",
        "../../schemas/biased_nonces/v1/ingest.proto",
    ];
    tonic_build::configure()
        .build_server(false)
        .build_client(true)
        .compile_protos(&proto_files, &[proto_root])?;
    for f in &proto_files {
        println!("cargo:rerun-if-changed={f}");
    }
    Ok(())
}
