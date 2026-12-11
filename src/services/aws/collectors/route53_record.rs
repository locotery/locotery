use async_trait::async_trait;
use aws_sdk_route53::{
    Client,
    types::{ResourceRecordSet, RrType},
};
use serde_json::json;

use crate::services::aws::collector::{
    CollectContext, CollectError, CollectResult, Collector, GLOBAL_REGION, NewResource,
};

const HOSTED_ZONE_ID_PREFIX: &str = "/hostedzone/";

pub struct Route53Record;

#[must_use]
pub fn record_resource(zone_id: &str, record: &ResourceRecordSet) -> NewResource {
    let name = record.name().trim_end_matches('.');
    let record_type = record.r#type().as_str();
    let alias = record.alias_target();
    let values: Vec<&str> = record
        .resource_records()
        .iter()
        .map(aws_sdk_route53::types::ResourceRecord::value)
        .collect();
    NewResource {
        arn: format!("arn:aws:route53:::hostedzone/{zone_id}/recordset/{name}/{record_type}"),
        region: GLOBAL_REGION.to_string(),
        resource_type: "record",
        name: Some(name.to_string()),
        tags: std::collections::BTreeMap::new(),
        metadata: json!({
            "zone_id": zone_id,
            "record_type": record_type,
            "ttl": record.ttl(),
            "values": values,
            "alias_target": alias.map(aws_sdk_route53::types::AliasTarget::dns_name),
            "set_identifier": record.set_identifier(),
            "routing": if record.weight().is_some() { "weighted" }
                else if record.failover().is_some() { "failover" }
                else if record.geo_location().is_some() { "geolocation" }
                else if record.region().is_some() { "latency" }
                else { "simple" },
        }),
    }
}

#[async_trait]
impl Collector for Route53Record {
    fn service(&self) -> &'static str {
        "route53-record"
    }

    fn is_global(&self) -> bool {
        true
    }

    async fn collect(&self, ctx: &CollectContext<'_>) -> CollectResult {
        let client = Client::new(ctx.config);
        let mut found = Vec::new();

        let mut zones = Vec::new();
        let mut pages = client.list_hosted_zones().into_paginator().send();
        while let Some(page) = pages
            .try_next()
            .await
            .map_err(|e| CollectError::api("route53:ListHostedZones", &e))?
        {
            zones.extend(
                page.hosted_zones()
                    .iter()
                    .map(|z| z.id().trim_start_matches(HOSTED_ZONE_ID_PREFIX).to_string()),
            );
        }

        for zone_id in &zones {
            let mut start: Option<(Option<String>, Option<RrType>, Option<String>)> = None;
            loop {
                let mut request = client.list_resource_record_sets().hosted_zone_id(zone_id);
                if let Some((name, rr_type, identifier)) = start.take() {
                    request = request
                        .set_start_record_name(name)
                        .set_start_record_type(rr_type)
                        .set_start_record_identifier(identifier);
                }
                let page = request
                    .send()
                    .await
                    .map_err(|e| CollectError::api("route53:ListResourceRecordSets", &e))?;
                found.extend(
                    page.resource_record_sets()
                        .iter()
                        .map(|r| record_resource(zone_id, r)),
                );
                if !page.is_truncated() {
                    break;
                }
                start = Some((
                    page.next_record_name().map(ToString::to_string),
                    page.next_record_type().cloned(),
                    page.next_record_identifier().map(ToString::to_string),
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
    fn record_is_keyed_by_zone_name_and_type() {
        let record = ResourceRecordSet::builder()
            .name("app.example.com.")
            .r#type(RrType::A)
            .ttl(300)
            .resource_records(
                aws_sdk_route53::types::ResourceRecord::builder()
                    .value("10.0.0.1")
                    .build()
                    .unwrap(),
            )
            .build()
            .unwrap();
        let r = record_resource("Z123", &record);
        assert_eq!(
            r.arn,
            "arn:aws:route53:::hostedzone/Z123/recordset/app.example.com/A"
        );
        assert_eq!(r.metadata["values"][0], "10.0.0.1");
        assert_eq!(r.metadata["routing"], "simple");
    }
}
