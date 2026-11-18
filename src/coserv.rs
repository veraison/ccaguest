// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

use crate::error::{Error, Result};
use crate::utils::validate_cca_rim_length;
use clap::ValueEnum;
use log::{debug, warn};
use std::path::PathBuf;
use tokio::runtime::Runtime;

use coserv_rs::coserv::corim_rs::{
    ClassIdTypeChoice, ClassMapBuilder, InstanceIdTypeChoice, TaggedBytes, TaggedUeidType, UeidType,
};

use coserv_rs::{
    coserv::{
        ArtifactTypeChoice, Coserv, CoservBuilder, CoservEnvQueryBuilder, CoservProfile,
        EnvironmentSelectorMap, OpensslVerifier, ResultTypeChoice, StatefulClassBuilder,
        StatefulInstanceBuilder, TimeStamp,
    },
    discovery::{ArtifactType, Capability, ResultVerificationKey},
};

use veraison_apiclient::{
    Discovery, DiscoveryBuilder,
    coserv::{QueryRunner, QueryRunnerBuilder},
    http::ConfigureHttp,
};

pub const DEFAULT_CCA_PLATFORM_PROFILE: &str = "tag:arm.com,2025:endorsements/cca_platform#1.0.0";
pub const DEFAULT_CCA_REALM_PROFILE: &str = "tag:arm.com,2025:endorsements/cca_realm#1.0.0";

#[derive(Debug, Clone, ValueEnum)]
pub enum ResultType {
    Collected,
    Source,
    Both,
}

impl From<&ResultType> for ResultTypeChoice {
    fn from(value: &ResultType) -> Self {
        match value {
            ResultType::Collected => ResultTypeChoice::CollectedArtifacts,
            ResultType::Source => ResultTypeChoice::SourceArtifacts,
            ResultType::Both => ResultTypeChoice::Both,
        }
    }
}

impl ResultType {
    /// Artifact categories that the CoSERV service must support to serve this result type.
    fn required_artifacts(&self) -> &'static [ArtifactType] {
        match self {
            ResultType::Collected => &[ArtifactType::Collected],
            ResultType::Source => &[ArtifactType::Source],
            ResultType::Both => &[ArtifactType::Collected, ArtifactType::Source],
        }
    }
}

/// Media type for unsigned CoSERV results.
const UNSIGNED_COSERV_MEDIA_TYPE: &str = "application/coserv+cbor";
/// Media type for signed CoSERV results.
const SIGNED_COSERV_MEDIA_TYPE: &str = "application/coserv+cose";

/// Check that the CoSERV service advertises support for `result_type` in its discovery
/// document capabilities, as per draft-ietf-rats-coserv §6.1.2.1.2 and §6.1.3.
///
/// Artifact support is advertised per profiled media type, so the check looks only at
/// the capability whose media type is the one that will be requested
/// (`application/coserv+cose` if `must_sign`, otherwise `application/coserv+cbor`) and
/// whose `profile` parameter exactly equals `profile`. That capability must list every
/// artifact category required by `result_type`.
fn check_result_type_supported(
    capabilities: &[Capability],
    profile: &str,
    must_sign: bool,
    result_type: &ResultType,
) -> Result<()> {
    let media_type = if must_sign {
        SIGNED_COSERV_MEDIA_TYPE
    } else {
        UNSIGNED_COSERV_MEDIA_TYPE
    };

    let capability = capabilities
        .iter()
        .find(|c| {
            c.media_type.essence_str() == media_type
                && c.media_type
                    .get_param("profile")
                    .is_some_and(|p| p.as_str() == profile)
        })
        .ok_or_else(|| {
            Error::custom(format!(
                "CoSERV service does not support media type {media_type}; profile=\"{profile}\""
            ))
        })?;

    let required = result_type.required_artifacts();
    if required
        .iter()
        .all(|a| capability.artifact_support.contains(a))
    {
        Ok(())
    } else {
        Err(Error::custom(format!(
            "result type {:?} is not supported by the CoSERV service for {media_type}; profile=\"{profile}\"",
            result_type
                .to_possible_value()
                .map_or_else(|| format!("{result_type:?}"), |v| v.get_name().to_string())
        )))
    }
}

/// create trust anchor query and run it against the CoSERV service
pub fn get_platform_ta_using_inst_id(
    inst_id: Vec<u8>,
    coserv_service_base_url: &str,
    ca_cert: Option<&PathBuf>,
    cache: Option<&PathBuf>,
    must_sign: bool,
    result_type: &ResultType,
) -> Result<Coserv<'static>> {
    let ta_query = trust_anchor_query_from_inst_id(inst_id, result_type)?;

    run_discovery_and_query(
        &ta_query,
        DEFAULT_CCA_PLATFORM_PROFILE,
        coserv_service_base_url,
        ca_cert,
        cache,
        must_sign,
        result_type,
    )
}

/// create reference value query for impl_id and run it against the CoSERV service
pub fn get_platform_rv_using_impl_id(
    impl_id: Vec<u8>,
    coserv_service_base_url: &str,
    ca_cert: Option<&PathBuf>,
    cache: Option<&PathBuf>,
    must_sign: bool,
    result_type: &ResultType,
) -> Result<Coserv<'static>> {
    let rv_query = reference_value_query_from_impl_id(impl_id, result_type)?;

    run_discovery_and_query(
        &rv_query,
        DEFAULT_CCA_PLATFORM_PROFILE,
        coserv_service_base_url,
        ca_cert,
        cache,
        must_sign,
        result_type,
    )
}

/// create reference value query for cca_rim and run it against the CoSERV service
pub fn get_realm_rv_using_cca_rim(
    cca_rim: Vec<u8>,
    coserv_service_base_url: &str,
    ca_cert: Option<&PathBuf>,
    cache: Option<&PathBuf>,
    must_sign: bool,
    result_type: &ResultType,
) -> Result<Coserv<'static>> {
    let rv_query = reference_value_query_from_cca_rim(cca_rim, result_type)?;

    run_discovery_and_query(
        &rv_query,
        DEFAULT_CCA_REALM_PROFILE,
        coserv_service_base_url,
        ca_cert,
        cache,
        must_sign,
        result_type,
    )
}

/// run discovery and query against the CoSERV service
///
/// `profile` must be the profile that `query` was built with. The discovery document
/// is checked for support of `result_type` under this profile.
fn run_discovery_and_query<'a>(
    query: &Coserv<'a>,
    profile: &str,
    coserv_service_base_url: &str,
    ca_cert: Option<&PathBuf>,
    cache: Option<&PathBuf>,
    must_sign: bool,
    result_type: &ResultType,
) -> Result<Coserv<'a>> {
    let rt = Runtime::new()
        .map_err(|e| Error::custom(format!("could not create tokio runtime: {e}")))?;

    rt.block_on(async {
        QueryClient::run_discovery(
            coserv_service_base_url,
            ca_cert,
            cache,
            profile,
            must_sign,
            result_type,
        )
        .await?
        .run_query(query, must_sign)
        .await
    })
}

/// Create a CoSERV query from CCA instance ID
pub fn trust_anchor_query_from_inst_id<'a>(
    inst_id: Vec<u8>,
    result_type: &ResultType,
) -> Result<Coserv<'a>> {
    if inst_id.len() != 33 {
        return Err(Error::InvalidValue {
            value: format!("got invalid inst_id length: {}", inst_id.len()),
            expected: "33 bytes",
        });
    }
    let ueid = UeidType::new(inst_id.as_slice().into());
    let cca_instance_id = InstanceIdTypeChoice::Ueid(TaggedUeidType::new(ueid));
    let instances = vec![
        StatefulInstanceBuilder::new()
            .environment(cca_instance_id)
            .build()?,
    ];

    // create query map
    let ta_query = CoservEnvQueryBuilder::new()
        .artifact_type(ArtifactTypeChoice::TrustAnchors)
        .result_type(result_type.into())
        .environment_selector(EnvironmentSelectorMap::Instance(instances))
        .build()?;

    // create coserv map
    let ta_coserv = CoservBuilder::new()
        .profile(CoservProfile::Uri(DEFAULT_CCA_PLATFORM_PROFILE.into()))
        .query(ta_query.into())
        .build()?;

    Ok(ta_coserv)
}

/// Create a CoSERV query from CCA implementation ID
pub fn reference_value_query_from_impl_id<'a>(
    impl_id: Vec<u8>,
    result_type: &ResultType,
) -> Result<Coserv<'a>> {
    if impl_id.len() != 32 {
        return Err(Error::InvalidValue {
            value: format!("got invalid impl_id length: {}", impl_id.len()),
            expected: "32 bytes",
        });
    }
    let id = ClassIdTypeChoice::Bytes(TaggedBytes::new(impl_id.as_slice().into()));
    let cca_class_map = ClassMapBuilder::new().class_id(id).build()?;

    let classes = vec![
        StatefulClassBuilder::new()
            .environment(cca_class_map)
            .build()?,
    ];

    // create query map
    let rv_query = CoservEnvQueryBuilder::new()
        .artifact_type(ArtifactTypeChoice::ReferenceValues)
        .result_type(result_type.into())
        .environment_selector(EnvironmentSelectorMap::Class(classes))
        .build()?;

    // create coserv map
    let rv_coserv = CoservBuilder::new()
        .profile(CoservProfile::Uri(DEFAULT_CCA_PLATFORM_PROFILE.into()))
        .query(rv_query.into())
        .build()?;

    Ok(rv_coserv)
}

/// Create a CoSERV query from CCA Realm Initial Measurement
pub fn reference_value_query_from_cca_rim<'a>(
    cca_rim: Vec<u8>,
    result_type: &ResultType,
) -> Result<Coserv<'a>> {
    validate_cca_rim_length(cca_rim.len())?;
    let id = ClassIdTypeChoice::Bytes(TaggedBytes::new(cca_rim.as_slice().into()));
    let cca_class_map = ClassMapBuilder::new().class_id(id).build()?;

    let classes = vec![
        StatefulClassBuilder::new()
            .environment(cca_class_map)
            .build()?,
    ];

    // create query map
    let rv_query = CoservEnvQueryBuilder::new()
        .artifact_type(ArtifactTypeChoice::ReferenceValues)
        .result_type(result_type.into())
        .environment_selector(EnvironmentSelectorMap::Class(classes))
        .build()?;

    // create coserv map
    let rv_coserv = CoservBuilder::new()
        .profile(CoservProfile::Uri(DEFAULT_CCA_REALM_PROFILE.into()))
        .query(rv_query.into())
        .build()?;

    Ok(rv_coserv)
}

/// Convenient wrapper around the [QueryRunner] that also includes a signature verifier and any
/// other client-side state that might be needed.
pub struct QueryClient {
    query_runner: QueryRunner,
    verifier: Option<OpensslVerifier>,
}

impl QueryClient {
    async fn run_discovery(
        coserv_service_base_url: &str,
        ca_cert: Option<&PathBuf>,
        cache_path: Option<&PathBuf>,
        profile: &str,
        must_sign: bool,
        result_type: &ResultType,
    ) -> Result<QueryClient> {
        let mut discovery_builder =
            DiscoveryBuilder::new().with_base_url(coserv_service_base_url.to_string());

        let mut builder = QueryRunnerBuilder::new();

        if let Some(ca_cert) = ca_cert {
            discovery_builder = discovery_builder.with_root_certificate(ca_cert.clone());
            builder = builder.with_root_certificate(ca_cert.clone());
        }

        if let Some(cache_path) = cache_path {
            discovery_builder = discovery_builder.with_default_disk_cache(cache_path.clone());
            builder = builder.with_default_disk_cache(cache_path.clone());
        }

        let discoverer = discovery_builder.build()?;

        let discovery_doc = Discovery::get_coserv_discovery_document_json(&discoverer).await?;

        debug!(
            "discovered api endpoints: {:?}",
            discovery_doc.api_endpoints
        );

        check_result_type_supported(&discovery_doc.capabilities, profile, must_sign, result_type)?;

        // Extract the request-response API endpoint
        let endpoint = discovery_doc
            .api_endpoints
            .get("CoSERVRequestResponse")
            .ok_or_else(|| {
                Error::custom("missing key CoSERVRequestResponse in discovery document")
            })?;

        // remove trailing slash from base url to avoid multiple slashes in final coserv_request_response_url
        let coserv_url = coserv_service_base_url.trim_end_matches("/");
        let coserv_request_response_url = format!("{coserv_url}{endpoint}");
        debug!("url for coserv query is: {coserv_request_response_url}");

        builder = builder.with_request_response_url(coserv_request_response_url);

        let query_runner = builder.build()?;

        // Extract the verification key and make an OpenSslVerifier from it
        let verification_key = discovery_doc.result_verification_key;
        let verifier = match verification_key {
            ResultVerificationKey::Jose(jwk) => {
                if jwk.is_empty() {
                    // It is not valid for the server to supply an empty key array
                    // (Servers that do not support signed results should omit the key array field altogether)
                    return Err(Error::custom(
                        "the CoSERV server has returned an empty set of jwk verification keys",
                    ));
                } else if jwk.len() > 1 {
                    // It is valid for the server to return multiple keys.
                    // However, we can't support this due to https://github.com/veraison/coserv-rs/issues/10
                    // We want to catch this as a visible error case.
                    return Err(Error::custom(
                        "the CoSERV server has returned multiple verification keys, which is valid but not supported",
                    ));
                } else {
                    let jwk_str = jwk[0].to_string();
                    debug!("The JWK string for the verification key is {}", jwk_str);
                    let verifier = OpensslVerifier::from_jwk(&jwk_str)?;
                    Some(verifier)
                }
            }
            ResultVerificationKey::Cose(_) => {
                // We requested the discovery document as JSON, not CBOR, so this case should not be possible
                return Err(Error::custom(
                    "verification key should be a JWK in a JSON discovery document",
                ));
            }
            ResultVerificationKey::Undefined => {
                // This is valid, and means that the server does not support verification
                debug!("The CoSERV server does not support signed results.");
                None
            }
        };

        Ok(QueryClient {
            query_runner,
            verifier,
        })
    }

    async fn run_query<'a>(&self, query: &Coserv<'a>, must_sign: bool) -> Result<Coserv<'a>> {
        if must_sign && !self.supports_signing() {
            return Err(Error::custom(
                "CoSERV Service does not support signing, but --must-sign was specified",
            ));
        }

        let result = if must_sign {
            if let Some(verifier) = &self.verifier {
                self.query_runner
                    .execute_query_signed_extracted(query, verifier)
                    .await?
            } else {
                return Err(Error::custom(
                    "signed CoSERV result was requested, but not supported by the server",
                ));
            }
        } else {
            self.query_runner.execute_query_unsigned(query).await?
        };

        // verify if query is same as result's query
        if query.query != result.query {
            return Err(Error::custom(
                "coserv query sent is not same as query received in coserv result",
            ));
        }

        // verify expiry
        if let Some(r) = &result.results
            && r.expiry <= TimeStamp::now()
        {
            warn!("fetched CoSERV result has expired");
        }
        Ok(result)
    }

    fn supports_signing(&self) -> bool {
        self.verifier.is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use coserv_rs::discovery::DiscoveryDocument;
    use std::collections::HashSet;

    fn fixture_capabilities() -> Vec<Capability> {
        let doc: DiscoveryDocument = serde_json::from_str(
            &std::fs::read_to_string("test/json/coservdiscoverydoc.json").unwrap(),
        )
        .unwrap();
        doc.capabilities
    }

    fn capability(media_type: &str, profile: &str, artifacts: &[ArtifactType]) -> Capability {
        Capability {
            media_type: format!("{media_type}; profile=\"{profile}\"")
                .parse()
                .unwrap(),
            artifact_support: artifacts.iter().cloned().collect::<HashSet<_>>(),
        }
    }

    #[test]
    fn collected_is_supported_by_fixture_signed_and_unsigned() {
        let caps = fixture_capabilities();
        for profile in [DEFAULT_CCA_PLATFORM_PROFILE, DEFAULT_CCA_REALM_PROFILE] {
            for must_sign in [false, true] {
                assert!(
                    check_result_type_supported(&caps, profile, must_sign, &ResultType::Collected)
                        .is_ok(),
                    "{profile} must_sign={must_sign}"
                );
            }
        }
    }

    #[test]
    fn realm_profile_is_checked_against_realm_capability() {
        // Only the platform profile is advertised: the realm check must fail.
        let caps = vec![capability(
            UNSIGNED_COSERV_MEDIA_TYPE,
            DEFAULT_CCA_PLATFORM_PROFILE,
            &[ArtifactType::Collected],
        )];
        assert!(
            check_result_type_supported(
                &caps,
                DEFAULT_CCA_PLATFORM_PROFILE,
                false,
                &ResultType::Collected
            )
            .is_ok()
        );
        let err = check_result_type_supported(
            &caps,
            DEFAULT_CCA_REALM_PROFILE,
            false,
            &ResultType::Collected,
        )
        .unwrap_err();
        assert!(err.to_string().contains("cca_realm"), "{err}");
    }

    #[test]
    fn source_and_both_are_rejected_by_fixture() {
        let caps = fixture_capabilities();
        for rt in [ResultType::Source, ResultType::Both] {
            let err = check_result_type_supported(&caps, DEFAULT_CCA_PLATFORM_PROFILE, false, &rt)
                .unwrap_err();
            assert!(err.to_string().contains("not supported"), "{err}");
        }
    }

    #[test]
    fn unadvertised_profile_is_rejected() {
        let caps = vec![capability(
            UNSIGNED_COSERV_MEDIA_TYPE,
            "tag:arm.com,2025:cca_platform#1.0.0",
            &[ArtifactType::Collected],
        )];
        let err = check_result_type_supported(
            &caps,
            DEFAULT_CCA_PLATFORM_PROFILE,
            false,
            &ResultType::Collected,
        )
        .unwrap_err();
        assert!(err.to_string().contains("does not support"), "{err}");
    }

    #[test]
    fn other_profiles_are_not_considered() {
        // Only another profile supports source, so source must be rejected for ours.
        let caps = vec![
            capability(
                UNSIGNED_COSERV_MEDIA_TYPE,
                DEFAULT_CCA_PLATFORM_PROFILE,
                &[ArtifactType::Collected],
            ),
            capability(
                UNSIGNED_COSERV_MEDIA_TYPE,
                "tag:other,2025:x",
                &[ArtifactType::Source],
            ),
        ];
        assert!(
            check_result_type_supported(
                &caps,
                DEFAULT_CCA_PLATFORM_PROFILE,
                false,
                &ResultType::Source
            )
            .is_err()
        );
    }

    #[test]
    fn signed_and_unsigned_variants_are_checked_separately() {
        // Only the unsigned variant is advertised: unsigned passes, signed is rejected.
        let caps = vec![capability(
            UNSIGNED_COSERV_MEDIA_TYPE,
            DEFAULT_CCA_PLATFORM_PROFILE,
            &[ArtifactType::Collected],
        )];
        assert!(
            check_result_type_supported(
                &caps,
                DEFAULT_CCA_PLATFORM_PROFILE,
                false,
                &ResultType::Collected
            )
            .is_ok()
        );
        assert!(
            check_result_type_supported(
                &caps,
                DEFAULT_CCA_PLATFORM_PROFILE,
                true,
                &ResultType::Collected
            )
            .is_err()
        );

        // Signed variant supports source, unsigned does not.
        let caps = vec![
            capability(
                UNSIGNED_COSERV_MEDIA_TYPE,
                DEFAULT_CCA_PLATFORM_PROFILE,
                &[ArtifactType::Collected],
            ),
            capability(
                SIGNED_COSERV_MEDIA_TYPE,
                DEFAULT_CCA_PLATFORM_PROFILE,
                &[ArtifactType::Collected, ArtifactType::Source],
            ),
        ];
        assert!(
            check_result_type_supported(
                &caps,
                DEFAULT_CCA_PLATFORM_PROFILE,
                true,
                &ResultType::Both
            )
            .is_ok()
        );
        assert!(
            check_result_type_supported(
                &caps,
                DEFAULT_CCA_PLATFORM_PROFILE,
                false,
                &ResultType::Both
            )
            .is_err()
        );
    }
}
