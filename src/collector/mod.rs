pub mod database;
pub mod endpoints;
pub mod proc_net;
pub mod system;

use crate::config::Config;
use crate::models::{DatabaseCheckResult, EndpointCheckResult, SystemSnapshot};

use self::database::DatabaseChecker;
use self::endpoints::EndpointChecker;
use self::system::SystemCollector;

/// Unified collector combining host metrics, listening ports, endpoints, and read-only DB checks.
pub struct Collector {
    system: SystemCollector,
    endpoints: EndpointChecker,
    databases: DatabaseChecker,
    config: Config,
}

impl Collector {
    pub fn new(config: Config) -> Result<Self, reqwest::Error> {
        let system = SystemCollector::new(
            config.server.hostname.clone(),
            config.server.top_processes_count,
        );
        let endpoints = EndpointChecker::new()?;
        let databases = DatabaseChecker::new();
        Ok(Self {
            system,
            endpoints,
            databases,
            config,
        })
    }

    /// Run a full non-root collection pass: host metrics, listening sockets, endpoints, and databases.
    pub async fn collect_once(
        &mut self,
    ) -> (
        SystemSnapshot,
        Vec<EndpointCheckResult>,
        Vec<DatabaseCheckResult>,
    ) {
        let snapshot = self.system.collect().await;
        let (endpoint_results, db_results) = tokio::join!(
            self.endpoints.check_all(&self.config.endpoints),
            self.databases.check_all(&self.config.databases)
        );
        (snapshot, endpoint_results, db_results)
    }
}
