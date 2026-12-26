fn main() -> Result<(), Box<dyn std::error::Error>> {
    let root = std::env::args_os()
        .nth(1)
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| {
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .parent()
                .unwrap()
                .to_path_buf()
        });
    dictation_protocol::export_typescript(&root.join("bindings/node/generated"))?;
    cbindgen::Builder::new()
        .with_crate(root.join("bindings/c"))
        .with_language(cbindgen::Language::C)
        .with_include_guard("DICTATION_API_H")
        .generate()?
        .write_to_file(root.join("bindings/c/dictation_api.h"));
    Ok(())
}
