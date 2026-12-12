use serde_json::Value;

use super::version::Version;

/// Where a component's version came from, which decides how far a finding can
/// be trusted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Source {
    /// The service reported the engine version itself.
    Engine,
    /// Read from a container image tag, which need not match what runs.
    ImageTag,
}

impl Source {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Engine => "engine",
            Self::ImageTag => "image-tag",
        }
    }
}

/// A piece of software on a resource, named the way NVD names it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Component {
    pub vendor: &'static str,
    pub product: &'static str,
    pub version: String,
    pub source: Source,
}

impl Component {
    /// The CPE 2.3 name NVD is queried with.
    #[must_use]
    pub fn cpe_name(&self) -> String {
        format!(
            "cpe:2.3:a:{}:{}:{}:*:*:*:*:*:*:*",
            self.vendor, self.product, self.version
        )
    }
}

type Product = (&'static str, &'static str);

const POSTGRESQL: Product = ("postgresql", "postgresql");
const MYSQL: Product = ("oracle", "mysql");
const MARIADB: Product = ("mariadb", "mariadb");
const REDIS: Product = ("redis", "redis");
const VALKEY: Product = ("lfprojects", "valkey");
const MEMCACHED: Product = ("memcached", "memcached");
const NGINX: Product = ("f5", "nginx");

/// Aurora MySQL reports its own scheme (`8.0.mysql_aurora.3.05.2`), which says
/// nothing reliable about the MySQL release, so it is left out.
fn rds_product(engine: &str) -> Option<Product> {
    match engine {
        "postgres" | "aurora-postgresql" => Some(POSTGRESQL),
        "mysql" => Some(MYSQL),
        "mariadb" => Some(MARIADB),
        _ => None,
    }
}

fn elasticache_product(engine: &str) -> Option<Product> {
    match engine {
        "redis" => Some(REDIS),
        "valkey" => Some(VALKEY),
        "memcached" => Some(MEMCACHED),
        _ => None,
    }
}

fn image_product(repository: &str) -> Option<Product> {
    match repository {
        "postgres" => Some(POSTGRESQL),
        "mysql" => Some(MYSQL),
        "mariadb" => Some(MARIADB),
        "redis" => Some(REDIS),
        "valkey" => Some(VALKEY),
        "memcached" => Some(MEMCACHED),
        "nginx" => Some(NGINX),
        _ => None,
    }
}

fn engine_component(product: Product, version: &str) -> Option<Component> {
    Version::parse(version)?;
    Some(Component {
        vendor: product.0,
        product: product.1,
        version: version.trim().to_string(),
        source: Source::Engine,
    })
}

/// How many segments make a tag a full release. A tag such as `1.25` leaves
/// the patch level open, and treating it as `1.25.0` would flag fixed builds.
fn full_release_segments(product: Product, version: &Version) -> usize {
    if product == POSTGRESQL && version.major() >= 10 {
        2
    } else {
        3
    }
}

/// The software in `repo/name:tag`, when the tag pins a full release of a
/// product NVD tracks.
fn image_component(image: &str) -> Option<Component> {
    let reference = image.split('@').next()?;
    let (path, tag) = reference.rsplit_once(':')?;
    if tag.contains('/') {
        return None;
    }
    let repository = path.rsplit('/').next()?;
    let product = image_product(repository)?;
    let release = tag.split('-').next()?;
    let parsed = Version::parse(release)?;
    if parsed.segment_count() < full_release_segments(product, &parsed) {
        return None;
    }
    Some(Component {
        vendor: product.0,
        product: product.1,
        version: release.to_string(),
        source: Source::ImageTag,
    })
}

/// The software a stored resource is known to run. Resource types without a
/// reliable version (EC2 AMIs, Lambda managed runtimes) yield nothing.
#[must_use]
pub fn components_for(service: &str, resource_type: &str, metadata: &Value) -> Vec<Component> {
    let text = |key: &str| metadata.get(key).and_then(Value::as_str);
    let engine = |lookup: fn(&str) -> Option<Product>| {
        let product = lookup(text("engine")?)?;
        engine_component(product, text("engine_version")?)
    };
    let mut found = match (service, resource_type) {
        ("rds", "db-instance" | "db-cluster") => engine(rds_product).into_iter().collect(),
        ("elasticache", "replication-group" | "cache-cluster") => {
            engine(elasticache_product).into_iter().collect()
        }
        ("ecs", "task-definition") => metadata
            .get("containers")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|container| image_component(container.get("image")?.as_str()?))
            .collect(),
        _ => Vec::new(),
    };
    found.sort();
    found.dedup();
    found
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn one(service: &str, resource_type: &str, metadata: &Value) -> Component {
        let found = components_for(service, resource_type, metadata);
        assert_eq!(found.len(), 1, "{found:?}");
        found.into_iter().next().unwrap()
    }

    #[test]
    fn rds_engines_map_to_their_nvd_product() {
        let pg = one(
            "rds",
            "db-instance",
            &json!({"engine": "postgres", "engine_version": "16.2"}),
        );
        assert_eq!(
            pg.cpe_name(),
            "cpe:2.3:a:postgresql:postgresql:16.2:*:*:*:*:*:*:*"
        );
        assert_eq!(pg.source, Source::Engine);

        let aurora = one(
            "rds",
            "db-cluster",
            &json!({"engine": "aurora-postgresql", "engine_version": "15.4"}),
        );
        assert_eq!(aurora.product, "postgresql");

        let mysql = one(
            "rds",
            "db-instance",
            &json!({"engine": "mysql", "engine_version": "8.0.35"}),
        );
        assert_eq!((mysql.vendor, mysql.product), ("oracle", "mysql"));
    }

    #[test]
    fn unmappable_engines_and_versions_are_skipped() {
        let aurora_mysql =
            json!({"engine": "aurora-mysql", "engine_version": "8.0.mysql_aurora.3.05.2"});
        assert_eq!(
            components_for("rds", "db-cluster", &aurora_mysql),
            Vec::new()
        );
        let oracle = json!({"engine": "oracle-ee", "engine_version": "19.0"});
        assert_eq!(components_for("rds", "db-instance", &oracle), Vec::new());
        let missing = json!({"engine": "postgres", "engine_version": null});
        assert_eq!(components_for("rds", "db-instance", &missing), Vec::new());
        assert_eq!(
            components_for("ec2", "instance", &json!({"image_id": "ami-1"})),
            Vec::new()
        );
        assert_eq!(
            components_for("lambda", "function", &json!({"runtime": "python3.14"})),
            Vec::new()
        );
    }

    #[test]
    fn elasticache_engines_map_including_valkey() {
        let valkey = one(
            "elasticache",
            "replication-group",
            &json!({"engine": "valkey", "engine_version": "8.0.1"}),
        );
        assert_eq!((valkey.vendor, valkey.product), ("lfprojects", "valkey"));
        let unversioned = json!({"engine": "redis", "engine_version": "6.x"});
        assert_eq!(
            components_for("elasticache", "cache-cluster", &unversioned),
            Vec::new()
        );
    }

    #[test]
    fn image_tags_count_only_when_they_pin_a_full_release() {
        let found = |image: &str| {
            components_for(
                "ecs",
                "task-definition",
                &json!({"containers": [{"name": "c", "image": image}]}),
            )
        };
        let redis = &found("public.ecr.aws/docker/library/redis:7.2.4-alpine")[0];
        assert_eq!((redis.product, redis.version.as_str()), ("redis", "7.2.4"));
        assert_eq!(redis.source, Source::ImageTag);
        assert_eq!(found("postgres:16.2")[0].version, "16.2");
        assert_eq!(
            found("123.dkr.ecr.eu-central-1.amazonaws.com/nginx:1.25.3")[0].version,
            "1.25.3"
        );

        assert_eq!(found("postgres:16"), Vec::new());
        assert_eq!(found("postgres:9.6"), Vec::new());
        assert_eq!(found("nginx:1.25"), Vec::new());
        assert_eq!(found("redis:latest"), Vec::new());
        assert_eq!(found("redis"), Vec::new());
        assert_eq!(
            found("123.dkr.ecr.eu-central-1.amazonaws.com/api:1.2.3"),
            Vec::new()
        );
        assert_eq!(found("localhost:5000/redis"), Vec::new());
    }

    #[test]
    fn duplicate_components_are_reported_once() {
        let metadata = json!({"containers": [
            {"name": "a", "image": "redis:7.2.4"},
            {"name": "b", "image": "redis:7.2.4-alpine"},
        ]});
        assert_eq!(components_for("ecs", "task-definition", &metadata).len(), 1);
    }
}
