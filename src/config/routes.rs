use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;
use std::{fs, io};

fn default_outbound_tag() -> String {
    "direct".to_string()
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct OutboundConfig {
    #[serde(default)]
    pub tag: String,
    #[serde(rename = "type")]
    pub outbound_type: String,
    #[serde(default)]
    pub server: Option<String>,
    #[serde(default)]
    pub address: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub uuid: Option<String>,
    #[serde(default)]
    pub alter_id: Option<u16>,
    #[serde(default)]
    pub cipher: Option<String>,
    #[serde(default)]
    pub network: Option<String>,
    #[serde(default)]
    pub flow: Option<String>,
    #[serde(default)]
    pub security: Option<String>,
    #[serde(default)]
    pub tls: Option<bool>,
    #[serde(default)]
    pub sni: Option<String>,
    #[serde(default)]
    pub ws_path: Option<String>,
    #[serde(default)]
    pub h2_path: Option<String>,
    #[serde(default)]
    pub h2_host: Option<String>,
    #[serde(default)]
    pub grpc_service_name: Option<String>,
    #[serde(default)]
    pub reality_public_key: Option<String>,
    #[serde(default)]
    pub reality_short_id: Option<String>,
    #[serde(default)]
    pub listen: Option<String>,
}

impl OutboundConfig {
    pub fn normalized_type(&self) -> String {
        let t = self.outbound_type.trim().to_lowercase();
        match t.as_str() {
            "freedom" => "direct".to_string(),
            "reject" => "block".to_string(),
            "socks5" => "socks".to_string(),
            "shadowsocks" => "ss".to_string(),
            _ => t,
        }
    }

    pub fn target_host(&self) -> Option<&str> {
        self.server.as_deref().or(self.address.as_deref())
    }

    pub(crate) fn native_endpoint(&self) -> io::Result<(&str, u16, &str)> {
        let invalid = |reason| io::Error::new(io::ErrorKind::InvalidInput, reason);
        let host = self
            .target_host()
            .filter(|host| !host.is_empty() && !host.chars().any(char::is_whitespace))
            .ok_or_else(|| invalid("missing or invalid outbound server"))?;
        let port = self
            .port
            .filter(|port| *port != 0)
            .ok_or_else(|| invalid("missing or invalid outbound port"))?;
        let password = self
            .password
            .as_deref()
            .filter(|password| !password.is_empty())
            .ok_or_else(|| invalid("missing outbound password"))?;
        match self.normalized_type().as_str() {
            "trojan" => {
                if self.tls == Some(false) {
                    return Err(invalid("Trojan outbound requires TLS"));
                }
                rustls::pki_types::ServerName::try_from(self.sni.as_deref().unwrap_or(host))
                    .map_err(|_| invalid("invalid Trojan TLS server name"))?;
            }
            "ss" if self.cipher.as_deref() != Some("aes-128-gcm") => {
                return Err(invalid("Shadowsocks outbound requires cipher aes-128-gcm"));
            }
            _ => {}
        }
        Ok((host, port, password))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct TomlRouteEntry {
    #[serde(default)]
    pub rules: Vec<String>,
    #[serde(default, rename = "Outs", alias = "outs")]
    pub outs: Vec<OutboundConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TomlRoutesFile {
    #[serde(default = "default_true")]
    pub enable: bool,
    #[serde(default)]
    pub routes: Vec<TomlRouteEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RuleConfig {
    #[serde(default)]
    pub node_id: Vec<u32>,
    #[serde(default)]
    pub network: Option<String>,
    #[serde(default)]
    pub domain: Vec<String>,
    #[serde(default)]
    pub domain_suffix: Vec<String>,
    #[serde(default)]
    pub domain_keyword: Vec<String>,
    #[serde(default)]
    pub ip: Vec<String>,
    #[serde(default)]
    pub port: Vec<String>,
    pub outbound: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoutesConfig {
    #[serde(default = "default_outbound_tag")]
    pub default_outbound: String,
    #[serde(default)]
    pub outbounds: Vec<OutboundConfig>,
    #[serde(default)]
    pub rules: Vec<RuleConfig>,
    #[serde(default)]
    pub toml_routes: Vec<TomlRouteEntry>,
}

impl Default for RoutesConfig {
    fn default() -> Self {
        Self {
            default_outbound: "direct".to_string(),
            outbounds: vec![
                OutboundConfig {
                    tag: "direct".to_string(),
                    outbound_type: "direct".to_string(),
                    ..Default::default()
                },
                OutboundConfig {
                    tag: "block".to_string(),
                    outbound_type: "block".to_string(),
                    ..Default::default()
                },
            ],
            rules: Vec::new(),
            toml_routes: Vec::new(),
        }
    }
}

impl RoutesConfig {
    pub fn load_from_file<P: AsRef<Path>>(path: P) -> io::Result<Self> {
        match fs::read_to_string(path) {
            Ok(content) => Self::parse_content(&content),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(Self::default()),
            Err(err) => Err(err),
        }
    }

    pub fn parse_content(content: &str) -> io::Result<Self> {
        // Do not include the original TOML or serde error in logs: it may contain credentials.
        let invalid = || io::Error::new(io::ErrorKind::InvalidData, "invalid routes TOML");
        let value: toml::Table = toml::from_str(content).map_err(|_| invalid())?;
        if value.contains_key("routes") || value.contains_key("enable") {
            let mut toml_file: TomlRoutesFile = toml::Value::Table(value.clone())
                .try_into()
                .map_err(|_| invalid())?;
            if !toml_file.enable {
                return Ok(Self::default());
            }
            if !toml_file.routes.is_empty() {
                let mut outbounds = Vec::new();
                for (r_idx, r) in toml_file.routes.iter_mut().enumerate() {
                    for (o_idx, o) in r.outs.iter_mut().enumerate() {
                        if o.tag.is_empty() {
                            o.tag = format!("route_{}_out_{}", r_idx, o_idx);
                        }
                        outbounds.push(o.clone());
                    }
                }
                return Self {
                    default_outbound: "direct".to_string(),
                    outbounds,
                    rules: Vec::new(),
                    toml_routes: toml_file.routes,
                }
                .validate_native_outbounds();
            }
        }

        let config: Self = toml::Value::Table(value)
            .try_into()
            .map_err(|_| invalid())?;
        config.validate_native_outbounds()
    }

    fn validate_native_outbounds(self) -> io::Result<Self> {
        for (rule, route) in self.toml_routes.iter().enumerate() {
            for (index, outbound) in route.outs.iter().enumerate() {
                validate_native(
                    outbound,
                    format_args!("routes[{}].Outs[{}]", rule + 1, index + 1),
                )?;
            }
        }
        for (index, outbound) in self.outbounds.iter().enumerate() {
            validate_native(outbound, format_args!("outbounds[{}]", index + 1))?;
        }
        Ok(self)
    }

    pub fn import_panel_routes(
        &mut self,
        panel_routes: &[serde_json::Value],
        custom_outbounds: &[serde_json::Value],
    ) {
        let mut new_outbounds = HashMap::new();

        for out_val in custom_outbounds {
            if let Ok(mut ob) = serde_json::from_value::<OutboundConfig>(out_val.clone()) {
                if ob.tag.is_empty() {
                    ob.tag = ob.normalized_type();
                }
                new_outbounds.insert(ob.tag.clone(), ob);
            }
        }

        new_outbounds
            .entry("direct".to_string())
            .or_insert_with(|| OutboundConfig {
                tag: "direct".to_string(),
                outbound_type: "direct".to_string(),
                ..Default::default()
            });
        new_outbounds
            .entry("block".to_string())
            .or_insert_with(|| OutboundConfig {
                tag: "block".to_string(),
                outbound_type: "block".to_string(),
                ..Default::default()
            });

        let mut converted_panel_routes = Vec::new();
        for r_val in panel_routes {
            let matches = r_val.get("match").and_then(|v| v.as_array());
            let action = r_val
                .get("action")
                .and_then(|v| v.as_str())
                .unwrap_or("direct");
            let action_val = r_val.get("action_value").and_then(|v| v.as_str());

            let rules_str: Vec<String> = matches
                .map(|arr| {
                    arr.iter()
                        .filter_map(|m| m.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default();

            if rules_str.is_empty() {
                continue;
            }

            let target_out = match action {
                "block" | "reject" | "block_ip" | "block_port" => "block",
                "direct" | "freedom" => "direct",
                "proxy" | "route" => action_val.unwrap_or("direct"),
                _ => action_val.unwrap_or("direct"),
            };

            let mut outs = Vec::new();
            if let Some(ob) = new_outbounds.get(target_out) {
                outs.push(ob.clone());
            } else {
                outs.push(OutboundConfig {
                    tag: target_out.to_string(),
                    outbound_type: target_out.to_string(),
                    ..Default::default()
                });
            }

            converted_panel_routes.push(TomlRouteEntry {
                rules: rules_str,
                outs,
            });
        }

        converted_panel_routes.append(&mut self.toml_routes);
        self.toml_routes = converted_panel_routes;

        for (_, ob) in new_outbounds {
            if !self.outbounds.iter().any(|o| o.tag == ob.tag) {
                self.outbounds.push(ob);
            }
        }
    }
}

fn validate_native(outbound: &OutboundConfig, location: std::fmt::Arguments<'_>) -> io::Result<()> {
    if matches!(outbound.normalized_type().as_str(), "trojan" | "ss") {
        outbound.native_endpoint().map_err(|err| {
            io::Error::new(io::ErrorKind::InvalidData, format!("{location}: {err}"))
        })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::DNSResolver;
    use crate::geo::GeoEngine;
    use crate::proxy::router::{MatchContext, OutboundDialer, Router};
    use std::sync::Arc;

    #[test]
    fn native_proxy_routes_pick_the_outbound_for_each_node() {
        let config = RoutesConfig::parse_content(
            r#"
            [[routes]]
            rules = ["node_id:101"]
            [[routes.Outs]]
            tag = "trojan-a"
            type = "trojan"
            server = "upstream.example.test"
            port = 443
            sni = "tls.example.test"
            password = "test"

            [[routes]]
            rules = ["node_id:102"]
            [[routes.Outs]]
            tag = "ss-b"
            type = "shadowsocks"
            server = "upstream.example.test"
            port = 10001
            cipher = "aes-128-gcm"
            password = "test"
        "#,
        )
        .unwrap();
        let router = Router::new(
            config,
            Arc::new(OutboundDialer::new(
                Arc::new(DNSResolver::default()),
                None,
                None,
                false,
            )),
            Arc::new(GeoEngine::default()),
        );
        for network in ["tcp", "udp"] {
            for (node_id, tag, kind) in [
                (101, "trojan-a", "trojan"),
                (102, "ss-b", "ss"),
                (103, "direct", "direct"),
            ] {
                let outbound = router.match_outbound(&MatchContext {
                    node_id,
                    network,
                    target_host: "example.test",
                    target_ip: None,
                    target_port: 443,
                    inbound_local_ip: None,
                });
                assert_eq!(outbound.tag, tag);
                assert_eq!(outbound.normalized_type(), kind);
            }
        }
    }

    #[test]
    fn invalid_native_proxy_routes_cannot_be_loaded_as_direct() {
        let routes = r#"
            [[routes]]
            rules = ["node_id:101"]
            [[routes.Outs]]
            type = "shadowsocks"
            server = "upstream.example.test"
            port = 10001
            cipher = "unsupported"
            password = "credential-placeholder"
        "#;
        let error = RoutesConfig::parse_content(routes).unwrap_err().to_string();
        assert!(error.contains("routes[1].Outs[1]"));
        assert!(!error.contains("credential-placeholder"));
        let malformed = routes.replace("port = 10001", "port = '10001'");
        assert!(RoutesConfig::parse_content(&malformed).is_err());
    }
}
