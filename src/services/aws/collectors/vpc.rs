use std::collections::BTreeMap;

use async_trait::async_trait;
use aws_sdk_ec2::{
    Client,
    types::{Address, FlowLog, InternetGateway, NatGateway, RouteTable, Subnet, Tag, VpcEndpoint},
};
use serde_json::json;

use crate::services::aws::collector::{
    CollectContext, CollectError, CollectResult, Collector, NewResource, arn, name_from_tags,
    tags_from,
};

pub struct VpcNetwork;

fn tag_map(tags: &[Tag]) -> BTreeMap<String, String> {
    tags_from(tags, |t| (t.key(), t.value()))
}

fn named(
    arn: String,
    region: &str,
    resource_type: &'static str,
    tags: BTreeMap<String, String>,
    metadata: serde_json::Value,
) -> NewResource {
    NewResource {
        arn,
        region: region.to_string(),
        resource_type,
        name: name_from_tags(&tags),
        tags,
        metadata,
    }
}

#[must_use]
pub fn subnet_resource(s: &Subnet, account_id: &str, region: &str) -> Option<NewResource> {
    let id = s.subnet_id()?;
    Some(named(
        arn("ec2", region, account_id, &format!("subnet/{id}")),
        region,
        "subnet",
        tag_map(s.tags()),
        json!({
            "subnet_id": id,
            "vpc_id": s.vpc_id(),
            "cidr_block": s.cidr_block(),
            "availability_zone": s.availability_zone(),
            "map_public_ip_on_launch": s.map_public_ip_on_launch(),
            "available_ip_count": s.available_ip_address_count(),
            "default_for_az": s.default_for_az(),
        }),
    ))
}

#[must_use]
pub fn route_table_resource(t: &RouteTable, account_id: &str, region: &str) -> Option<NewResource> {
    let id = t.route_table_id()?;
    Some(named(
        arn("ec2", region, account_id, &format!("route-table/{id}")),
        region,
        "route-table",
        tag_map(t.tags()),
        json!({
            "route_table_id": id,
            "vpc_id": t.vpc_id(),
            "main": t.associations().iter().any(|a| a.main() == Some(true)),
            "associated_subnets": t.associations().iter().filter_map(|a| a.subnet_id()).collect::<Vec<_>>(),
            "routes": t.routes().iter().map(|r| json!({
                "destination": r.destination_cidr_block()
                    .or_else(|| r.destination_ipv6_cidr_block())
                    .or_else(|| r.destination_prefix_list_id()),
                "gateway": r.gateway_id(),
                "nat_gateway": r.nat_gateway_id(),
                "transit_gateway": r.transit_gateway_id(),
                "vpc_peering_connection": r.vpc_peering_connection_id(),
                "instance": r.instance_id(),
                "network_interface": r.network_interface_id(),
            })).collect::<Vec<_>>(),
        }),
    ))
}

#[must_use]
pub fn internet_gateway_resource(
    g: &InternetGateway,
    account_id: &str,
    region: &str,
) -> Option<NewResource> {
    let id = g.internet_gateway_id()?;
    Some(named(
        arn("ec2", region, account_id, &format!("internet-gateway/{id}")),
        region,
        "internet-gateway",
        tag_map(g.tags()),
        json!({
            "internet_gateway_id": id,
            "attached_vpcs": g.attachments().iter().filter_map(|a| a.vpc_id()).collect::<Vec<_>>(),
        }),
    ))
}

#[must_use]
pub fn nat_gateway_resource(n: &NatGateway, account_id: &str, region: &str) -> Option<NewResource> {
    let id = n.nat_gateway_id()?;
    let state = n.state().map(aws_sdk_ec2::types::NatGatewayState::as_str);
    if state == Some("deleted") {
        return None;
    }
    Some(named(
        arn("ec2", region, account_id, &format!("natgateway/{id}")),
        region,
        "nat-gateway",
        tag_map(n.tags()),
        json!({
            "nat_gateway_id": id,
            "state": state,
            "connectivity_type": n.connectivity_type().map(aws_sdk_ec2::types::ConnectivityType::as_str),
            "vpc_id": n.vpc_id(),
            "subnet_id": n.subnet_id(),
            "addresses": n.nat_gateway_addresses().iter().map(|a| json!({
                "public_ip": a.public_ip(),
                "private_ip": a.private_ip(),
                "allocation_id": a.allocation_id(),
            })).collect::<Vec<_>>(),
        }),
    ))
}

#[must_use]
pub fn elastic_ip_resource(a: &Address, account_id: &str, region: &str) -> Option<NewResource> {
    let allocation_id = a.allocation_id()?;
    Some(named(
        arn(
            "ec2",
            region,
            account_id,
            &format!("elastic-ip/{allocation_id}"),
        ),
        region,
        "elastic-ip",
        tag_map(a.tags()),
        json!({
            "allocation_id": allocation_id,
            "public_ip": a.public_ip(),
            "domain": a.domain().map(aws_sdk_ec2::types::DomainType::as_str),
            "association_id": a.association_id(),
            "instance_id": a.instance_id(),
            "network_interface_id": a.network_interface_id(),
            "private_ip": a.private_ip_address(),
        }),
    ))
}

#[must_use]
pub fn flow_log_resource(f: &FlowLog, account_id: &str, region: &str) -> Option<NewResource> {
    let id = f.flow_log_id()?;
    Some(named(
        arn("ec2", region, account_id, &format!("vpc-flow-log/{id}")),
        region,
        "flow-log",
        tag_map(f.tags()),
        json!({
            "flow_log_id": id,
            "resource_id": f.resource_id(),
            "traffic_type": f.traffic_type().map(aws_sdk_ec2::types::TrafficType::as_str),
            "log_destination_type": f.log_destination_type().map(aws_sdk_ec2::types::LogDestinationType::as_str),
            "log_destination": f.log_destination(),
            "log_group_name": f.log_group_name(),
            "status": f.flow_log_status(),
            "max_aggregation_interval": f.max_aggregation_interval(),
        }),
    ))
}

#[must_use]
pub fn vpc_endpoint_resource(
    e: &VpcEndpoint,
    account_id: &str,
    region: &str,
) -> Option<NewResource> {
    let id = e.vpc_endpoint_id()?;
    let state = e.state().map(aws_sdk_ec2::types::State::as_str);
    if state == Some("deleted") {
        return None;
    }
    Some(named(
        arn("ec2", region, account_id, &format!("vpc-endpoint/{id}")),
        region,
        "vpc-endpoint",
        tag_map(e.tags()),
        json!({
            "vpc_endpoint_id": id,
            "vpc_id": e.vpc_id(),
            "service_name": e.service_name(),
            "endpoint_type": e.vpc_endpoint_type().map(aws_sdk_ec2::types::VpcEndpointType::as_str),
            "state": state,
            "private_dns_enabled": e.private_dns_enabled(),
            "route_table_ids": e.route_table_ids(),
            "subnet_ids": e.subnet_ids(),
        }),
    ))
}

#[async_trait]
impl Collector for VpcNetwork {
    fn service(&self) -> &'static str {
        "vpc"
    }

    async fn collect(&self, ctx: &CollectContext<'_>) -> CollectResult {
        let client = Client::new(ctx.config);
        let (account, region) = (ctx.account_id, ctx.region);
        let mut found = Vec::new();

        let mut pages = client.describe_subnets().into_paginator().send();
        while let Some(page) = pages
            .try_next()
            .await
            .map_err(|e| CollectError::api("ec2:DescribeSubnets", &e))?
        {
            found.extend(
                page.subnets()
                    .iter()
                    .filter_map(|s| subnet_resource(s, account, region)),
            );
        }

        let mut pages = client.describe_route_tables().into_paginator().send();
        while let Some(page) = pages
            .try_next()
            .await
            .map_err(|e| CollectError::api("ec2:DescribeRouteTables", &e))?
        {
            found.extend(
                page.route_tables()
                    .iter()
                    .filter_map(|t| route_table_resource(t, account, region)),
            );
        }

        let mut pages = client.describe_internet_gateways().into_paginator().send();
        while let Some(page) = pages
            .try_next()
            .await
            .map_err(|e| CollectError::api("ec2:DescribeInternetGateways", &e))?
        {
            found.extend(
                page.internet_gateways()
                    .iter()
                    .filter_map(|g| internet_gateway_resource(g, account, region)),
            );
        }

        let mut pages = client.describe_nat_gateways().into_paginator().send();
        while let Some(page) = pages
            .try_next()
            .await
            .map_err(|e| CollectError::api("ec2:DescribeNatGateways", &e))?
        {
            found.extend(
                page.nat_gateways()
                    .iter()
                    .filter_map(|n| nat_gateway_resource(n, account, region)),
            );
        }

        let addresses = client
            .describe_addresses()
            .send()
            .await
            .map_err(|e| CollectError::api("ec2:DescribeAddresses", &e))?;
        found.extend(
            addresses
                .addresses()
                .iter()
                .filter_map(|a| elastic_ip_resource(a, account, region)),
        );

        let mut pages = client.describe_flow_logs().into_paginator().send();
        while let Some(page) = pages
            .try_next()
            .await
            .map_err(|e| CollectError::api("ec2:DescribeFlowLogs", &e))?
        {
            found.extend(
                page.flow_logs()
                    .iter()
                    .filter_map(|f| flow_log_resource(f, account, region)),
            );
        }

        let mut pages = client.describe_vpc_endpoints().into_paginator().send();
        while let Some(page) = pages
            .try_next()
            .await
            .map_err(|e| CollectError::api("ec2:DescribeVpcEndpoints", &e))?
        {
            found.extend(
                page.vpc_endpoints()
                    .iter()
                    .filter_map(|e| vpc_endpoint_resource(e, account, region)),
            );
        }

        Ok(found)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_a_subnet_and_names_it_from_the_name_tag() {
        let subnet = Subnet::builder()
            .subnet_id("subnet-1")
            .vpc_id("vpc-1")
            .cidr_block("10.0.1.0/24")
            .tags(Tag::builder().key("Name").value("private-a").build())
            .build();
        let r = subnet_resource(&subnet, "123456789012", "eu-central-1").unwrap();
        assert_eq!(
            r.arn,
            "arn:aws:ec2:eu-central-1:123456789012:subnet/subnet-1"
        );
        assert_eq!(r.name.as_deref(), Some("private-a"));
        assert_eq!(r.metadata["cidr_block"], "10.0.1.0/24");
    }

    #[test]
    fn deleted_nat_gateways_are_not_inventoried() {
        let nat = NatGateway::builder()
            .nat_gateway_id("nat-1")
            .state(aws_sdk_ec2::types::NatGatewayState::Deleted)
            .build();
        assert!(nat_gateway_resource(&nat, "123456789012", "eu-central-1").is_none());
    }

    #[test]
    fn route_table_marks_the_main_table() {
        let table = RouteTable::builder()
            .route_table_id("rtb-1")
            .associations(
                aws_sdk_ec2::types::RouteTableAssociation::builder()
                    .main(true)
                    .build(),
            )
            .build();
        let r = route_table_resource(&table, "123456789012", "eu-central-1").unwrap();
        assert_eq!(r.metadata["main"], true);
    }
}
