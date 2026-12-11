use std::collections::BTreeMap;

use async_trait::async_trait;
use aws_sdk_ssm::{
    Client,
    types::{MaintenanceWindowIdentity, ResourceTypeForTagging},
};
use serde_json::json;

use crate::services::aws::collector::{
    CollectContext, CollectError, CollectResult, Collector, NewResource, arn, name_from_tags,
    tags_from,
};

pub struct SsmMaintenance;

#[must_use]
pub fn maintenance_window_resource(
    window: &MaintenanceWindowIdentity,
    tags: BTreeMap<String, String>,
    account_id: &str,
    region: &str,
) -> Option<NewResource> {
    let id = window.window_id()?;
    Some(NewResource {
        arn: arn(
            "ssm",
            region,
            account_id,
            &format!("maintenancewindow/{id}"),
        ),
        region: region.to_string(),
        resource_type: "maintenance-window",
        name: window
            .name()
            .map(ToString::to_string)
            .or_else(|| name_from_tags(&tags)),
        tags,
        metadata: json!({
            "window_id": id,
            "enabled": window.enabled(),
            "schedule": window.schedule(),
            "schedule_timezone": window.schedule_timezone(),
            "duration_hours": window.duration(),
            "cutoff_hours": window.cutoff(),
            "next_execution_time": window.next_execution_time(),
        }),
    })
}

#[async_trait]
impl Collector for SsmMaintenance {
    fn service(&self) -> &'static str {
        "ssm-maintenance"
    }

    async fn collect(&self, ctx: &CollectContext<'_>) -> CollectResult {
        let client = Client::new(ctx.config);
        let mut found = Vec::new();

        let mut next = None;
        loop {
            let page = client
                .describe_maintenance_windows()
                .set_next_token(next.take())
                .send()
                .await
                .map_err(|e| CollectError::api("ssm:DescribeMaintenanceWindows", &e))?;
            for window in page.window_identities() {
                let Some(id) = window.window_id() else {
                    continue;
                };
                let tags = client
                    .list_tags_for_resource()
                    .resource_type(ResourceTypeForTagging::MaintenanceWindow)
                    .resource_id(id)
                    .send()
                    .await
                    .map_err(|e| CollectError::api("ssm:ListTagsForResource", &e))?;
                found.extend(maintenance_window_resource(
                    window,
                    tags_from(tags.tag_list(), |t| (Some(t.key()), Some(t.value()))),
                    ctx.account_id,
                    ctx.region,
                ));
            }
            match page.next_token() {
                Some(token) => next = Some(token.to_string()),
                None => break,
            }
        }

        Ok(found)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_a_window_by_id() {
        let window = MaintenanceWindowIdentity::builder()
            .window_id("mw-0123")
            .name("weekly")
            .enabled(true)
            .schedule("cron(0 4 ? * SUN *)")
            .build();
        let r =
            maintenance_window_resource(&window, BTreeMap::new(), "123456789012", "eu-central-1")
                .unwrap();
        assert_eq!(
            r.arn,
            "arn:aws:ssm:eu-central-1:123456789012:maintenancewindow/mw-0123"
        );
        assert_eq!(r.metadata["enabled"], true);
    }
}
