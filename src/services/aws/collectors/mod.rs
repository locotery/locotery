pub mod cloudfront;
pub mod ec2;
pub mod ecs;
pub mod elasticache;
pub mod elbv2;
pub mod iam;
pub mod kms;
pub mod rds;
pub mod route53;
pub mod s3;
pub mod ssm;

use super::collector::Collector;

/// Every service Locotery inventories.
#[must_use]
pub fn all() -> Vec<Box<dyn Collector>> {
    vec![
        Box::new(ec2::Ec2),
        Box::new(ecs::Ecs),
        Box::new(rds::Rds),
        Box::new(elasticache::ElastiCache),
        Box::new(elbv2::Elbv2),
        Box::new(cloudfront::CloudFront),
        Box::new(s3::S3),
        Box::new(iam::Iam),
        Box::new(kms::Kms),
        Box::new(route53::Route53),
        Box::new(ssm::Ssm),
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
