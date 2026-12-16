//! gRPC clients for the tenant service, wire-compatible with the Go
//! `pkg/grpcclient` package (structpb envelopes for permission/policy, the
//! typed `tenant.TenantService` messages for public tenant info).

use prost_types::{Struct, Value, value::Kind};
use std::{collections::BTreeMap, collections::HashMap, time::Duration};
use tonic::{
    Request, Status,
    client::Grpc,
    codegen::http::uri::PathAndQuery,
    metadata::MetadataValue,
    transport::{Channel, Endpoint},
};
use tonic_prost::ProstCodec;

const CHECK_PERMISSION: &str = "/tenant.PermissionService/CheckPermission";
const CATALOG_POLICY: &str = "/tenant.CatalogPolicyService/GetPublicCatalogPolicy";
const TENANT_PUBLIC_INFO: &str = "/tenant.TenantService/GetTenantPublicInfo";
const VALIDATE_TENANT_STATUS: &str = "/tenant.TenantService/ValidateTenantStatus";
const CHECK_ACTIVE_MEMBER: &str = "/tenant.MembershipService/CheckActiveMembership";

#[derive(Clone, PartialEq, prost::Message)]
pub struct TenantPublicInfoRequest {
    #[prost(string, repeated, tag = "1")]
    pub tenant_ids: Vec<String>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct TenantPublicInfo {
    #[prost(string, tag = "1")]
    pub tenant_id: String,
    #[prost(string, tag = "2")]
    pub name: String,
    #[prost(string, tag = "3")]
    pub address_formatted: String,
    #[prost(double, tag = "4")]
    pub latitude: f64,
    #[prost(double, tag = "5")]
    pub longitude: f64,
    #[prost(bool, tag = "6")]
    pub has_location: bool,
    #[prost(bool, tag = "7")]
    pub is_active: bool,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct TenantPublicInfoResponse {
    #[prost(message, repeated, tag = "1")]
    pub tenants: Vec<TenantPublicInfo>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct ValidateTenantRequest {
    #[prost(string, tag = "1")]
    pub tenant_id: String,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct ValidateTenantResponse {
    #[prost(bool, tag = "1")]
    pub is_active: bool,
    #[prost(string, tag = "2")]
    pub message: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CatalogPolicy {
    pub open: bool,
    pub applied_version: i64,
    pub desired_version: i64,
}

#[derive(Debug)]
pub enum CallError {
    Rpc(Status),
    Timeout,
    Invalid,
}

impl std::fmt::Display for CallError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CallError::Rpc(status) => write!(
                f,
                "rpc error: code = {:?} desc = {}",
                status.code(),
                status.message()
            ),
            CallError::Timeout => f.write_str("context deadline exceeded"),
            CallError::Invalid => f.write_str("invalid response"),
        }
    }
}

/// Connection to the tenant service shared by the three logical clients.
#[derive(Clone)]
pub struct TenantRpc {
    channel: Channel,
    timeout: Duration,
}

pub fn lazy_channel(target: &str) -> Result<Channel, String> {
    let uri = if target.contains("://") {
        target.to_owned()
    } else {
        format!("http://{target}")
    };
    Endpoint::from_shared(uri)
        .map(|endpoint| endpoint.connect_lazy())
        .map_err(|err| err.to_string())
}

fn struct_of(fields: &[(&str, &str)]) -> Struct {
    Struct {
        fields: fields
            .iter()
            .map(|(k, v)| {
                (
                    (*k).to_owned(),
                    Value {
                        kind: Some(Kind::StringValue((*v).to_owned())),
                    },
                )
            })
            .collect::<BTreeMap<_, _>>(),
    }
}

impl TenantRpc {
    pub fn new(channel: Channel, timeout: Duration) -> Self {
        Self { channel, timeout }
    }

    async fn unary<Req, Resp>(
        &self,
        path: &'static str,
        message: Req,
        request_id: Option<&str>,
    ) -> Result<Resp, CallError>
    where
        Req: prost::Message + Send + Sync + 'static,
        Resp: prost::Message + Default + Send + Sync + 'static,
    {
        let call = async {
            let mut grpc = Grpc::new(self.channel.clone());
            grpc.ready()
                .await
                .map_err(|err| CallError::Rpc(Status::unavailable(err.to_string())))?;
            let mut request = Request::new(message);
            if let Some(id) = request_id.and_then(|id| MetadataValue::try_from(id).ok()) {
                request.metadata_mut().insert("x-request-id", id);
            }
            grpc.unary(
                request,
                PathAndQuery::from_static(path),
                ProstCodec::<Req, Resp>::default(),
            )
            .await
            .map(|response| response.into_inner())
            .map_err(CallError::Rpc)
        };
        if self.timeout.is_zero() {
            return call.await;
        }
        match tokio::time::timeout(self.timeout, call).await {
            Ok(result) => result,
            Err(_) => Err(CallError::Timeout),
        }
    }

    pub async fn check_permission(
        &self,
        tenant_id: &str,
        role_id: &str,
        member_id: &str,
        permission: &str,
        request_id: Option<&str>,
    ) -> Result<bool, CallError> {
        let request = struct_of(&[
            ("role_id", role_id),
            ("permission", permission),
            ("tenant_id", tenant_id),
            ("member_id", member_id),
        ]);
        let response: Struct = self.unary(CHECK_PERMISSION, request, request_id).await?;
        Ok(matches!(
            response.fields.get("allowed").and_then(|v| v.kind.as_ref()),
            Some(Kind::BoolValue(true))
        ))
    }

    pub async fn public_catalog_policy(
        &self,
        request_id: Option<&str>,
    ) -> Result<CatalogPolicy, CallError> {
        let response: Struct = self
            .unary(CATALOG_POLICY, Struct::default(), request_id)
            .await?;
        parse_catalog_policy(&response).ok_or(CallError::Invalid)
    }

    pub async fn tenant_public_info(
        &self,
        tenant_ids: Vec<String>,
        request_id: Option<&str>,
    ) -> Result<HashMap<String, TenantPublicInfo>, CallError> {
        let response: TenantPublicInfoResponse = self
            .unary(
                TENANT_PUBLIC_INFO,
                TenantPublicInfoRequest { tenant_ids },
                request_id,
            )
            .await?;
        Ok(response
            .tenants
            .into_iter()
            .map(|tenant| (tenant.tenant_id.clone(), tenant))
            .collect())
    }

    /// Go `membershipClient.CheckActiveMember` (`active` must be a bool).
    pub async fn check_active_member(
        &self,
        tenant_id: &str,
        member_id: &str,
        request_id: Option<&str>,
    ) -> Result<bool, CallError> {
        let request = struct_of(&[("tenant_id", tenant_id), ("member_id", member_id)]);
        let response: Struct = self.unary(CHECK_ACTIVE_MEMBER, request, request_id).await?;
        match response.fields.get("active").and_then(|v| v.kind.as_ref()) {
            Some(Kind::BoolValue(active)) => Ok(*active),
            _ => Err(CallError::Invalid),
        }
    }

    /// Go `tenantClient.ValidateTenantStatus`: `(is_active, err)`.
    pub async fn validate_tenant_status(
        &self,
        tenant_id: &str,
        request_id: Option<&str>,
    ) -> Result<bool, CallError> {
        let response: ValidateTenantResponse = self
            .unary(
                VALIDATE_TENANT_STATUS,
                ValidateTenantRequest {
                    tenant_id: tenant_id.to_string(),
                },
                request_id,
            )
            .await?;
        Ok(response.is_active)
    }
}

/// Mirrors Go `ParseCatalogPolicy`: every field is required and the versions
/// must be non-negative integers with `applied <= desired`.
pub fn parse_catalog_policy(response: &Struct) -> Option<CatalogPolicy> {
    let open = match response.fields.get("open")?.kind.as_ref()? {
        Kind::BoolValue(value) => *value,
        _ => return None,
    };
    let version = |key: &str| -> Option<i64> {
        match response.fields.get(key)?.kind.as_ref()? {
            Kind::NumberValue(n) if *n >= 0.0 && n.trunc() == *n => Some(*n as i64),
            _ => None,
        }
    };
    let policy = CatalogPolicy {
        open,
        applied_version: version("applied_version")?,
        desired_version: version("desired_version")?,
    };
    if policy.open && policy.desired_version > 0 && policy.applied_version == 0 {
        return None;
    }
    if policy.applied_version > policy.desired_version {
        return None;
    }
    Some(policy)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(fields: &[(&str, Kind)]) -> Struct {
        Struct {
            fields: fields
                .iter()
                .map(|(k, v)| {
                    (
                        (*k).to_owned(),
                        Value {
                            kind: Some(v.clone()),
                        },
                    )
                })
                .collect(),
        }
    }

    #[test]
    fn catalog_policy_parsing_matches_go() {
        let ok = policy(&[
            ("open", Kind::BoolValue(true)),
            ("applied_version", Kind::NumberValue(2.0)),
            ("desired_version", Kind::NumberValue(2.0)),
        ]);
        assert_eq!(
            parse_catalog_policy(&ok),
            Some(CatalogPolicy {
                open: true,
                applied_version: 2,
                desired_version: 2
            })
        );
        let missing = policy(&[
            ("open", Kind::BoolValue(true)),
            ("applied_version", Kind::NumberValue(1.0)),
        ]);
        assert!(parse_catalog_policy(&missing).is_none());
        let fractional = policy(&[
            ("open", Kind::BoolValue(false)),
            ("applied_version", Kind::NumberValue(0.5)),
            ("desired_version", Kind::NumberValue(1.0)),
        ]);
        assert!(parse_catalog_policy(&fractional).is_none());
        let unapplied_open = policy(&[
            ("open", Kind::BoolValue(true)),
            ("applied_version", Kind::NumberValue(0.0)),
            ("desired_version", Kind::NumberValue(3.0)),
        ]);
        assert!(parse_catalog_policy(&unapplied_open).is_none());
        let ahead = policy(&[
            ("open", Kind::BoolValue(false)),
            ("applied_version", Kind::NumberValue(4.0)),
            ("desired_version", Kind::NumberValue(3.0)),
        ]);
        assert!(parse_catalog_policy(&ahead).is_none());
        let string_open = policy(&[
            ("open", Kind::StringValue("true".into())),
            ("applied_version", Kind::NumberValue(0.0)),
            ("desired_version", Kind::NumberValue(0.0)),
        ]);
        assert!(parse_catalog_policy(&string_open).is_none());
    }
}
