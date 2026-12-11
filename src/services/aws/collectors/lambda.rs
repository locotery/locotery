use std::collections::BTreeMap;

use async_trait::async_trait;
use aws_sdk_lambda::{Client, types::FunctionConfiguration};
use serde_json::json;

use crate::services::aws::collector::{
    CollectContext, CollectError, CollectResult, Collector, NewResource, name_from_tags,
};

pub struct Lambda;

#[must_use]
pub fn function_resource(
    f: &FunctionConfiguration,
    tags: BTreeMap<String, String>,
    region: &str,
) -> Option<NewResource> {
    let arn = f.function_arn()?;
    Some(NewResource {
        arn: arn.to_string(),
        region: region.to_string(),
        resource_type: "function",
        name: f
            .function_name()
            .map(ToString::to_string)
            .or_else(|| name_from_tags(&tags)),
        tags,
        metadata: json!({
            "runtime": f.runtime().map(aws_sdk_lambda::types::Runtime::as_str),
            "handler": f.handler(),
            "role": f.role(),
            "memory_mb": f.memory_size(),
            "timeout_seconds": f.timeout(),
            "package_type": f.package_type().map(aws_sdk_lambda::types::PackageType::as_str),
            "architectures": f
                .architectures()
                .iter()
                .map(aws_sdk_lambda::types::Architecture::as_str)
                .collect::<Vec<_>>(),
            "kms_key_arn": f.kms_key_arn(),
            "vpc_subnet_ids": f.vpc_config().map(aws_sdk_lambda::types::VpcConfigResponse::subnet_ids),
            "vpc_security_group_ids": f.vpc_config().map(aws_sdk_lambda::types::VpcConfigResponse::security_group_ids),
            "state": f.state().map(aws_sdk_lambda::types::State::as_str),
            "last_modified": f.last_modified(),
        }),
    })
}

#[async_trait]
impl Collector for Lambda {
    fn service(&self) -> &'static str {
        "lambda"
    }

    async fn collect(&self, ctx: &CollectContext<'_>) -> CollectResult {
        let client = Client::new(ctx.config);
        let mut found = Vec::new();

        let mut pages = client.list_functions().into_paginator().send();
        while let Some(page) = pages
            .try_next()
            .await
            .map_err(|e| CollectError::api("lambda:ListFunctions", &e))?
        {
            for function in page.functions() {
                let Some(arn) = function.function_arn() else {
                    continue;
                };
                let tags = client
                    .list_tags()
                    .resource(arn)
                    .send()
                    .await
                    .map_err(|e| CollectError::api("lambda:ListTags", &e))?;
                found.extend(function_resource(
                    function,
                    tags.tags().map_or_default(|t| {
                        t.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
                    }),
                    ctx.region,
                ));
            }
        }

        Ok(found)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_a_function_without_its_environment() {
        let function = FunctionConfiguration::builder()
            .function_name("ingest")
            .function_arn("arn:aws:lambda:eu-central-1:123456789012:function:ingest")
            .runtime(aws_sdk_lambda::types::Runtime::Python314)
            .memory_size(256)
            .build();
        let r = function_resource(&function, BTreeMap::new(), "eu-central-1").unwrap();
        assert_eq!(r.name.as_deref(), Some("ingest"));
        assert_eq!(r.metadata["runtime"], "python3.14");
        assert!(r.metadata.get("environment").is_none());
    }
}
