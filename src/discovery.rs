//! LAN mDNS discovery for both RustyDrop (`_rustydrop._tcp.local.`) and rustyfiles Ferry (`_rustyfiles._udp.local.`).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use mdns_sd::{ServiceDaemon, ServiceEvent, ServiceInfo};
use serde::Serialize;

const SERVICE_RUSTYDROP: &str = "_rustydrop._tcp.local.";
const SERVICE_FERRY: &str = "_rustyfiles._udp.local.";

#[derive(Clone, Debug, Serialize)]
pub struct DiscoveredDevice {
    pub id: String,
    pub name: String,
    pub os: String,
    pub ip: String,
    pub port: u16,
    pub kind: String,
}

pub struct Discovery {
    daemon: Option<ServiceDaemon>,
    registered_fullname: Option<String>,
    pub devices: Arc<Mutex<Vec<DiscoveredDevice>>>,
}

impl Discovery {
    pub fn start(device_name: &str, ip: &str, port: u16, announce: bool) -> Self {
        let devices: Arc<Mutex<Vec<DiscoveredDevice>>> = Arc::new(Mutex::new(Vec::new()));
        let Ok(daemon) = ServiceDaemon::new() else {
            return Self { daemon: None, registered_fullname: None, devices };
        };

        let mut registered_fullname = None;
        if announce {
            let safe_id = device_name
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
                .take(24)
                .collect::<String>();
            let instance = if safe_id.is_empty() { "rustydrop-pc".into() } else { safe_id };
            let host = format!("{instance}.local.");
            let mut props = HashMap::new();
            props.insert("name".into(), device_name.to_string());
            props.insert("os".into(), "windows".into());
            props.insert("proto".into(), "1".into());
            if let Ok(info) = ServiceInfo::new(SERVICE_RUSTYDROP, &instance, &host, ip, port, props) {
                let fullname = info.get_fullname().to_string();
                if daemon.register(info).is_ok() {
                    registered_fullname = Some(fullname);
                }
            }
        }

        // Browse both RustyDrop and rustyfiles Ferry services on background threads
        for (svc_type, kind_label) in [(SERVICE_RUSTYDROP, "RustyDrop"), (SERVICE_FERRY, "Ferry")] {
            if let Ok(rx) = daemon.browse(svc_type) {
                let store = devices.clone();
                std::thread::spawn(move || {
                    while let Ok(event) = rx.recv() {
                        match event {
                            ServiceEvent::ServiceResolved(info) => {
                                let ip_str = info
                                    .get_addresses_v4()
                                    .into_iter()
                                    .next()
                                    .map(|a| a.to_string())
                                    .unwrap_or_default();
                                if ip_str.is_empty() {
                                    continue;
                                }
                                let props = info.get_properties();
                                let name = props
                                    .get_property_val_str("name")
                                    .map(str::to_string)
                                    .unwrap_or_else(|| info.get_fullname().to_string());
                                let os = props
                                    .get_property_val_str("os")
                                    .map(str::to_string)
                                    .unwrap_or_else(|| "unknown".into());
                                let id = info.get_fullname().to_string();
                                let dev = DiscoveredDevice {
                                    id: id.clone(),
                                    name,
                                    os,
                                    ip: ip_str,
                                    port: info.get_port(),
                                    kind: kind_label.into(),
                                };
                                if let Ok(mut list) = store.lock() {
                                    if let Some(existing) = list.iter_mut().find(|d| d.id == id) {
                                        *existing = dev;
                                    } else {
                                        list.push(dev);
                                    }
                                }
                            }
                            ServiceEvent::ServiceRemoved(_, fullname) => {
                                if let Ok(mut list) = store.lock() {
                                    list.retain(|d| d.id != fullname);
                                }
                            }
                            _ => {}
                        }
                    }
                });
            }
        }

        Self { daemon: Some(daemon), registered_fullname, devices }
    }

    pub fn snapshot(&self) -> Vec<DiscoveredDevice> {
        self.devices.lock().map(|v| v.clone()).unwrap_or_default()
    }
}

impl Drop for Discovery {
    fn drop(&mut self) {
        if let Some(daemon) = &self.daemon {
            if let Some(name) = &self.registered_fullname {
                let _ = daemon.unregister(name);
            }
            let _ = daemon.shutdown();
        }
    }
}
