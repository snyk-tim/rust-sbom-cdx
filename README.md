# Rust SBOM Generator with CycloneDX

This is a Rust application that demonstrates how to generate Software Bill of Materials (SBOM) files using the CycloneDX format. The application creates a sample SBOM with multiple components and outputs it in both JSON and XML formats for CycloneDX versions 1.4 and 1.5.

## Features

- Generates SBOM with sample components (serde, tokio, uuid)
- Outputs in CycloneDX version 1.4 and 1.5
- Supports both JSON and XML formats
- Includes component metadata (author, version, description)

## Usage

To build and run the application:

```bash
cargo run
```

This will output the SBOM in all four formats:
- CycloneDX 1.4 JSON
- CycloneDX 1.4 XML
- CycloneDX 1.5 JSON
- CycloneDX 1.5 XML

## License

This example project is provided as-is for demonstration purposes.
