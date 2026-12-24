pub mod audit;
pub mod billing;
pub mod license;
pub mod policy;
pub mod proxy;
pub mod scanner;
pub mod ssrf;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const STUDIO_BRAND: &str = "Kamil Solutions";
pub const STUDIO_DOMAIN: &str = "kamilsolutions.live";
pub const STUDIO_EMAIL: &str = "kamil228778@gmail.com";
pub const PRODUCT_URL: &str = "https://egressgate.kamilsolutions.live";
