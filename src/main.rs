use cyclonedx_bom::prelude::*;
use cyclonedx_bom::models::{
    component::{Component, Components, Classification},
    dependency::{Dependency, Dependencies},
    metadata::Metadata,
};
use cyclonedx_bom::external_models::{
    date_time::DateTime,
    normalized_string::NormalizedString,
};
use std::error::Error;
use uuid::Uuid;

fn create_sample_sbom() -> Result<Bom, Box<dyn Error>> {
    // Create sample components (dependencies)
    let mut components = Vec::new();

    let mut serde_component = Component::new(
        Classification::Library,
        "serde",
        "1.0.215",
        Some("serde-1.0.215".to_string()),
    );
    serde_component.author = Some(NormalizedString::new("Erick Tryzelaar, David Tolnay"));
    serde_component.description = Some(NormalizedString::new("A generic serialization/deserialization framework"));
    components.push(serde_component);

    let mut tokio_component = Component::new(
        Classification::Library,
        "tokio",
        "1.41.1",
        Some("tokio-1.41.1".to_string()),
    );
    tokio_component.author = Some(NormalizedString::new("Tokio Contributors"));
    tokio_component.description = Some(NormalizedString::new("An event-driven, non-blocking I/O platform"));
    components.push(tokio_component);

    let mut uuid_component = Component::new(
        Classification::Library,
        "uuid",
        "1.10.0",
        Some("uuid-1.10.0".to_string()),
    );
    uuid_component.author = Some(NormalizedString::new("Ashley Mannix"));
    uuid_component.description = Some(NormalizedString::new("A library to generate and parse UUIDs"));
    components.push(uuid_component);

    let main_component = Component::new(
        Classification::Application,
        "rust-sbom-cdx",
        "0.1.0",
        Some("rust-sbom-cdx-0.1.0".to_string()),
    );

    let mut metadata = Metadata::default();
    metadata.component = Some(main_component);
    metadata.timestamp = Some(DateTime::now()?);

    let mut dependencies = Vec::new();
    dependencies.push(Dependency {
        dependency_ref: "rust-sbom-cdx-0.1.0".to_string(),
        dependencies: vec![
            "serde-1.0.215".to_string(),
            "tokio-1.41.1".to_string(),
            "uuid-1.10.0".to_string(),
        ],
    });

    let serial_number = format!("urn:uuid:{}", Uuid::new_v4());
    let mut bom = Bom::default();
    bom.serial_number = Some(UrnUuid(serial_number));
    bom.version = 1;
    bom.metadata = Some(metadata);
    bom.components = Some(Components(components));
    bom.dependencies = Some(Dependencies(dependencies));

    Ok(bom)
}

fn print_sbom_all_formats(bom: Bom) -> Result<(), Box<dyn Error>> {
    println!("{}", "=".repeat(80));
    println!("CycloneDX Version 1.4 - JSON Format");
    println!("{}", "=".repeat(80));
    let mut json_v14 = Vec::new();
    let bom_v14 = bom.clone();
    bom_v14.output_as_json_v1_4(&mut json_v14)?;
    println!("{}", String::from_utf8(json_v14)?);
    println!();

    println!("{}", "=".repeat(80));
    println!("CycloneDX Version 1.4 - XML Format");
    println!("{}", "=".repeat(80));
    let mut xml_v14 = Vec::new();
    let bom_v14 = bom.clone();
    bom_v14.output_as_xml_v1_4(&mut xml_v14)?;
    println!("{}", String::from_utf8(xml_v14)?);
    println!();

    println!("{}", "=".repeat(80));
    println!("CycloneDX Version 1.5 - JSON Format");
    println!("{}", "=".repeat(80));
    let mut json_v15 = Vec::new();
    let bom_v15 = bom.clone();
    bom_v15.output_as_json_v1_5(&mut json_v15)?;
    println!("{}", String::from_utf8(json_v15)?);
    println!();

    println!("{}", "=".repeat(80));
    println!("CycloneDX Version 1.5 - XML Format");
    println!("{}", "=".repeat(80));
    let mut xml_v15 = Vec::new();
    bom.output_as_xml_v1_5(&mut xml_v15)?;
    println!("{}", String::from_utf8(xml_v15)?);
    println!();

    Ok(())
}

fn main() -> Result<(), Box<dyn Error>> {
    println!("CycloneDX SBOM Generator - Rust Example");
    println!("=======================================\n");

    let sbom = create_sample_sbom()?;
    print_sbom_all_formats(sbom)?;

    println!("SBOM generation completed successfully!");

    Ok(())
}
