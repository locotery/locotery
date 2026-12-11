pub mod acm;
pub mod autoscaling;
pub mod cloudfront;
pub mod cloudfront_policy;
pub mod ec2;
pub mod ecr;
pub mod ecs;
pub mod ecs_config;
pub mod elasticache;
pub mod elbv2;
pub mod elbv2_config;
pub mod eventbridge;
pub mod guardduty;
pub mod iam;
pub mod iam_identity;
pub mod kms;
pub mod lambda;
pub mod logs;
pub mod rds;
pub mod rds_config;
pub mod route53;
pub mod route53_record;
pub mod s3;
pub mod ses;
pub mod ssm;
pub mod ssm_maintenance;
pub mod vpc;
pub mod wafv2;

use super::collector::Collector;

/// Every service Locotery inventories.
#[must_use]
pub fn all() -> Vec<Box<dyn Collector>> {
    vec![
        Box::new(ec2::Ec2),
        Box::new(vpc::VpcNetwork),
        Box::new(ecs::Ecs),
        Box::new(ecs_config::EcsConfig),
        Box::new(rds::Rds),
        Box::new(rds_config::RdsConfig),
        Box::new(elasticache::ElastiCache),
        Box::new(elbv2::Elbv2),
        Box::new(elbv2_config::Elbv2Config),
        Box::new(cloudfront::CloudFront),
        Box::new(cloudfront_policy::CloudFrontPolicy),
        Box::new(s3::S3),
        Box::new(iam::Iam),
        Box::new(iam_identity::IamIdentity),
        Box::new(kms::Kms),
        Box::new(route53::Route53),
        Box::new(route53_record::Route53Record),
        Box::new(ssm::Ssm),
        Box::new(ssm_maintenance::SsmMaintenance),
        Box::new(acm::Acm),
        Box::new(wafv2::WafRegional),
        Box::new(wafv2::WafCloudFront),
        Box::new(ecr::Ecr),
        Box::new(autoscaling::AutoScaling),
        Box::new(logs::Logs),
        Box::new(eventbridge::EventBridge),
        Box::new(lambda::Lambda),
        Box::new(guardduty::GuardDuty),
        Box::new(ses::Ses),
    ]
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    #[test]
    fn service_names_are_unique() {
        let all = super::all();
        let names: BTreeSet<_> = all.iter().map(|c| c.service()).collect();
        assert_eq!(names.len(), all.len());
    }
}
