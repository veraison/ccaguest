// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

use crate::error::{Error, Result};
use base64::{Engine as _, engine::general_purpose};
use log::debug;
use std::fs;
use std::path::{Path, PathBuf};
use url::Url;

/// Validates that an input file exists and is readable.
pub fn validate_input_file_path(path: &str) -> Result<PathBuf> {
    let path_buf = PathBuf::from(path);
    if path_buf.is_file() {
        Ok(path_buf)
    } else {
        Err(Error::custom(format!(
            "file '{}' not found",
            path_buf.display()
        )))
    }
}

/// Validates that an input byte source exists and is not a directory.
///
/// Unlike [validate_input_file_path], this accepts non-regular files such as
/// character devices (e.g. `/dev/zero`, `/dev/urandom`), named pipes (FIFOs)
/// and process substitutions (e.g. `/dev/fd/63`). The path is deliberately
/// not opened here: opening a FIFO would block until a writer appears and
/// could consume data meant for the actual read.
pub fn validate_input_source_path(path: &str) -> Result<PathBuf> {
    let path_buf = PathBuf::from(path);
    match fs::metadata(&path_buf) {
        Ok(metadata) if metadata.is_dir() => Err(Error::custom(format!(
            "'{}' is a directory, expected a file, device or pipe",
            path_buf.display()
        ))),
        Ok(_) => Ok(path_buf),
        Err(e) => Err(Error::custom(format!(
            "cannot access '{}': {e}",
            path_buf.display()
        ))),
    }
}

/// Validates that an input directory exists and is readable.
pub fn validate_input_directory_path(path: &str) -> Result<PathBuf> {
    let path_buf = PathBuf::from(path);
    if path_buf.is_dir() {
        Ok(path_buf)
    } else {
        Err(Error::custom(format!(
            "directory '{}' not found",
            path_buf.display()
        )))
    }
}

/// validate_output_path will check if output path is valid.
pub fn validate_output_path(path: &str) -> Result<PathBuf> {
    if path.trim().is_empty() {
        return Err(Error::custom("output path is empty"));
    }
    let path_buf = PathBuf::from(path);
    Ok(path_buf)
}

/// validate_base_url will check if the provided URL is valid base URL.
pub fn validate_base_url(url: &str) -> Result<String> {
    let parsed_url = Url::parse(url)?;

    if parsed_url.cannot_be_a_base() {
        return Err(Error::RelativeUrlWithoutBase);
    }

    let scheme = parsed_url.scheme();
    if scheme != "http" && scheme != "https" {
        return Err(Error::IncorrectScheme {
            scheme: scheme.to_string(),
        });
    }

    Ok(url.to_string())
}

/// decode_base64_url_nopad will decode a base64url-encoded string (without padding) into bytes.
pub fn decode_base64_url_nopad(encoded: &str) -> Result<Vec<u8>> {
    Ok(general_purpose::URL_SAFE_NO_PAD.decode(encoded)?)
}

/// decode_base64_std_nopad will decode a Standard base64-encoded string (without padding) into bytes.
fn decode_base64_std_nopad(encoded: &str) -> Result<Vec<u8>> {
    Ok(general_purpose::STANDARD_NO_PAD.decode(encoded)?)
}

/// decode_base64 with decode_base64_url_nopad, if it fails then try decode_base64_std_nopad
pub fn decode_base64(encoded: &str) -> Result<Vec<u8>> {
    let encoded = encoded.trim_end_matches('=');
    match decode_base64_url_nopad(encoded) {
        Ok(decoded) => Ok(decoded),
        Err(_) => decode_base64_std_nopad(encoded),
    }
}

/// write given content to output file
pub fn write_output_to_file<C>(content: C, output: &Path) -> Result<()>
where
    C: AsRef<[u8]>,
{
    if let Some(parent) = output.parent()
        && !parent.is_dir()
        && !parent.is_empty()
    {
        fs::create_dir_all(parent)?;
        debug!("created parent directory: {:?}", parent);
    }
    fs::write(output, content)?;
    Ok(())
}

/// check if output file already exist and is allowed to overwrite
pub fn check_output_file(output: &Path, force: bool) -> Result<()> {
    if output.is_file() && !force {
        return Err(Error::custom(format!(
            "Output file '{:?}' already exists. Use --force to overwrite.",
            output
        )));
    }
    Ok(())
}

// Validate CCA RIM (Realm Initial Measurements) Length
pub fn validate_cca_rim_length(len: usize) -> Result<()> {
    match len {
        32 | 48 | 64 => Ok(()),
        _ => Err(Error::InvalidValue {
            value: format!("got invalid cca_rim length: {}", len),
            expected: "32, 48 or 64 bytes",
        }),
    }
}

/// validate_uuid will parse and validate the provided UUID string.
pub fn validate_uuid(uuid: &str) -> Result<uuid::Uuid> {
    match uuid::Uuid::parse_str(uuid) {
        Ok(uuid) => Ok(uuid),
        Err(e) => Err(Error::custom(format!("Invalid UUID: {}: {}", uuid, e))),
    }
}

// Validate that the policy rules are valid Rego source code.
pub fn validate_policy_rules(path: &Path, rules: &[u8]) -> Result<()> {
    let rego = String::from_utf8(rules.to_vec()).map_err(|err| {
        Error::custom(format!("policy file is not valid UTF-8 Rego source: {err}"))
    })?;

    regorus::Engine::new()
        .add_policy(path.to_string_lossy().into_owned(), rego)
        .map_err(|err| Error::custom(format!("invalid Rego policy: {err}")))?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_valid_input_file_path() {
        let result = validate_input_file_path("test/json/iak.jwk");
        assert!(result.is_ok());
    }

    #[test]
    fn test_invalid_input_file_path() {
        let result = validate_input_file_path(".../abc.txt");
        assert!(result.is_err());
    }

    #[test]
    fn test_invalid_input_file_path_2() {
        let result = validate_input_file_path("docs");
        assert!(result.is_err());
    }

    #[test]
    fn test_input_source_path_regular_file() {
        assert!(validate_input_source_path("test/json/iak.jwk").is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn test_input_source_path_char_device() {
        assert!(validate_input_source_path("/dev/zero").is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn test_input_source_path_fifo() {
        let dir = tempfile::tempdir().unwrap();
        let fifo = dir.path().join("nonce.fifo");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap();
        assert!(status.success());
        assert!(validate_input_source_path(fifo.to_str().unwrap()).is_ok());
    }

    #[test]
    fn test_input_source_path_rejects_directory_and_missing() {
        assert!(validate_input_source_path("docs").is_err());
        assert!(validate_input_source_path(".../abc.txt").is_err());
    }

    #[test]
    fn test_valid_input_directory_path() {
        let result = validate_input_directory_path("docs");
        assert!(result.is_ok());
    }

    #[test]
    fn test_invalid_input_directory_path() {
        let result = validate_input_directory_path("abc");
        assert!(result.is_err());
    }

    #[test]
    fn test_invalid_output_path() {
        let result = validate_output_path("");
        assert!(result.is_err());
    }

    #[test]
    fn test_valid_base_url() {
        let result = validate_base_url("http://example.com/");
        assert!(result.is_ok());
    }

    #[test]
    fn test_invalid_base_url() {
        let result = validate_base_url("example.com/");
        assert!(result.is_err());
    }
}
