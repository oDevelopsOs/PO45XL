#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]


use serde::{Deserialize, Serialize};

use std::process::Command;

use sysinfo::System;

use battery::Manager as BatteryManager;

use wmi::{COMLibrary, WMIConnection};

use wmi::Variant;

use uuid::Uuid;

use std::fs;

use std::path::{Path, PathBuf};

use std::env;

use jsonwebtoken::{encode, decode, Header, Algorithm, Validation, EncodingKey, DecodingKey};
use chrono::{Utc, Duration};
use log::{info, warn, error};
use aes_gcm::Aes256Gcm;
use aes_gcm::aead::{Aead, KeyInit};

use rust_socketio::ClientBuilder;
use rust_socketio::Payload;
use std::sync::Arc;
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;
use tokio::task::JoinSet;
use tauri::Manager;

mod podman_setup;
mod job_processor;

// Encryption utilities
const ENCRYPTION_KEY: &[u8; 32] = b"your-32-byte-encryption-key-here"; // In production, derive from secure source

fn encrypt_data(data: &str) -> Result<Vec<u8>, String> {
    let key = aes_gcm::Key::<Aes256Gcm>::from(*ENCRYPTION_KEY);
    let cipher = Aes256Gcm::new(&key);
    let nonce = aes_gcm::Nonce::from(*b"unique nonce"); // In production, use random nonce
    cipher.encrypt(&nonce, data.as_bytes()).map_err(|e| format!("Encryption failed: {}", e))
}

fn decrypt_data(encrypted_data: &[u8]) -> Result<String, String> {
    let key = aes_gcm::Key::<Aes256Gcm>::from(*ENCRYPTION_KEY);
    let cipher = Aes256Gcm::new(&key);
    let nonce = aes_gcm::Nonce::from(*b"unique nonce");
    let decrypted = cipher.decrypt(&nonce, encrypted_data).map_err(|e| format!("Decryption failed: {}", e))?;
    String::from_utf8(decrypted).map_err(|e| format!("Invalid UTF-8: {}", e))
}


#[derive(Serialize, Deserialize)]
struct Credentials {
    email: String,
    password: String,
    device_id: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct Claims {
    sub: String,
    exp: usize,
    device_id: String,
}

#[derive(Serialize, Deserialize)]
struct DeviceInfo {
    device_id: String,
    name: String,
    status: String,
    last_seen: String,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SystemInfo {
    cpu_usage: f32,
    total_cpu_cores: f32,
    ram_usage: RamUsage,
    disk_usage: DiskUsage,
    bandwidth_usage: BandwidthUsage,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RamUsage {
    used: f32,
    total: f32,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DiskUsage {
    used: f32,
    total: f32,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BandwidthUsage {
    used: f32,
    total: f32,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PodSummary {
    active: u32,
    inactive: u32,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct NetworkStats {
    upload: f32,
    download: f32,
}

#[derive(Serialize, Deserialize, Debug)]
#[serde(rename_all = "camelCase")]
struct ResourceLimits {
    cpu_limit: f32,
    ram_limit_gb: f32,
    disk_limit_gb: f32,
    network_limit_mbps: f32,
}

#[derive(Serialize, Deserialize, Debug)]
#[serde(rename_all = "camelCase")]
struct PodConfig {
    name: String,
    workload_type: String,
    cpu: f32,
    ram: u32,
    disk: u32,
    bandwidth_limit: String,
}

#[derive(Serialize, Deserialize, Debug)]
#[serde(rename_all = "camelCase")]
struct DockerfileConfig {
    #[serde(rename = "type")]
    config_type: String,
    base_image: String,
    ports: Option<Vec<u32>>,
    commands: Option<Vec<String>>,
    env: Option<std::collections::HashMap<String, String>>,
    volumes: Option<Vec<String>>,
    workdir: Option<String>,
    cmd: Option<Vec<String>>,
    pod_id: Option<String>,
}

#[derive(Serialize, Deserialize, Debug)]
#[serde(rename_all = "camelCase")]
struct PodInfo {
    id: String,
    name: String,
    status: String,
    created: String,
    cpu: f32,
    ram: u32,
    disk: u32,
    bandwidth_limit: String,
}

#[derive(Serialize, Deserialize, Debug)]
#[serde(rename_all = "camelCase")]
struct AlertThresholds {
    cpu_threshold: f32,
    ram_threshold: f32,
    disk_threshold: f32,
    temp_threshold: f32,
}

#[derive(Serialize, Deserialize, Debug)]
#[serde(rename_all = "camelCase")]
struct Alert {
    alert_type: String,
    message: String,
    severity: String,
    timestamp: String,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SystemVitals {
    cpu_temp: Option<f32>,
    is_approximate: bool,
    cpu_usage: f32,
    ram_usage: RamUsage,
    disk_usage: DiskUsage,
    battery: BatteryInfo,
    energy_consumption_wh: f32,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BatteryInfo {
    percentage: f32,
    status: String,
}

// Usa serde_json::Value para capturar una respuesta flexible de tu API
#[tauri::command]
async fn login(credentials: Credentials) -> Result<serde_json::Value, String> {
    info!("Login attempt for user: {}", credentials.email);
    let client = reqwest::Client::new();
    // IMPORTANTE: Reemplaza esta URL con tu endpoint real
    let api_url = "http://localhost:3003/auth/provider/login";

    let device_id = credentials.device_id.unwrap_or_else(|| Uuid::new_v4().to_string());

    let login_payload = serde_json::json!({
        "email": credentials.email,
        "password": credentials.password,
        "device_id": device_id.clone()
    });

    let response = client
        .post(api_url)
        .json(&login_payload)
        .send()
        .await;

    match response {
        Ok(res) => {
            if res.status().is_success() {
                let json_response: serde_json::Value = res.json().await.map_err(|e| e.to_string())?;
                // Assuming the response contains an access_token
                if let Some(token) = json_response.get("access_token").and_then(|t| t.as_str()) {
                    // Save token to file
                    save_token(token)?;
                    // Generate JWT for local use
                    let claims = Claims {
                        sub: credentials.email.clone(),
                        exp: (Utc::now() + Duration::hours(24)).timestamp() as usize,
                        device_id: device_id.clone(),
                    };
                    let key = EncodingKey::from_secret("your-secret-key".as_ref());
                    let jwt = encode(&Header::default(), &claims, &key).map_err(|e| e.to_string())?;
                    save_jwt(&jwt)?;
                    info!("Login successful for user: {}", credentials.email);
                }
                Ok(json_response)
            } else {
                let error_body = res.text().await.unwrap_or_else(|_| "Error al leer la respuesta del servidor.".to_string());
                warn!("Login failed for user: {} - {}", credentials.email, error_body);
                Err(error_body)
            }
        }
        Err(e) => {
            error!("Login error for user: {} - {}", credentials.email, e);
            Err(e.to_string())
        }
    }
}

// Comando para registro
#[tauri::command]
async fn register(credentials: Credentials) -> Result<serde_json::Value, String> {
    let client = reqwest::Client::new();
    let api_url = "http://localhost:3003/auth/provider/register";

    let device_id = credentials.device_id.unwrap_or_else(|| Uuid::new_v4().to_string());

    let register_payload = serde_json::json!({
        "email": credentials.email,
        "password": credentials.password,
        "device_id": device_id
    });

    let response = client
        .post(api_url)
        .json(&register_payload)
        .send()
        .await;

    match response {
        Ok(res) => {
            if res.status().is_success() {
                res.json::<serde_json::Value>().await.map_err(|e| e.to_string())
            } else {
                let error_body = res.text().await.unwrap_or_else(|_| "Error al leer la respuesta del servidor.".to_string());
                Err(error_body)
            }
        }
        Err(e) => Err(e.to_string()),
    }
}

#[tauri::command]
fn get_system_info() -> SystemInfo {
    info!("Retrieving system information");
    let mut sys = System::new_all();
    sys.refresh_all();

    // CPU usage
    let cpu_usage = {
        sys.refresh_cpu();
        let cpus = sys.cpus();
        if cpus.is_empty() {
            0.0
        } else {
            cpus.iter().map(|cpu| cpu.cpu_usage()).sum::<f32>() / cpus.len() as f32
        }
    };

    // Total CPU cores
    let total_cpu_cores = sys.cpus().len() as f32;

    // RAM usage
    let total_memory = sys.total_memory() as f32 / 1024.0 / 1024.0 / 1024.0; // GB
    let used_memory = sys.used_memory() as f32 / 1024.0 / 1024.0 / 1024.0; // GB

    // Disk usage - assuming main disk
    let disks = sysinfo::Disks::new_with_refreshed_list();
    let mut total_disk = 0.0;
    let mut used_disk = 0.0;
    if let Some(disk) = disks.iter().next() {
        total_disk = disk.total_space() as f32 / 1024.0 / 1024.0 / 1024.0; // GB
        used_disk = (disk.total_space() - disk.available_space()) as f32 / 1024.0 / 1024.0 / 1024.0; // GB
    }

    // Bandwidth usage - get current network stats
    let network_stats = match get_real_network_stats() {
        Ok(stats) => stats,
        Err(_) => NetworkStats { upload: 0.0, download: 0.0 },
    };
    let used_bandwidth = network_stats.upload + network_stats.download; // Current usage in Mbps
    let total_bandwidth = match get_total_bandwidth() {
        Ok(bw) => bw,
        Err(_) => 1000.0, // Fallback to 1 Gbps if detection fails
    };

    info!("System info retrieved: CPU {:.1}%, Total Cores {:.0}, RAM {:.1}/{:.1} GB, Disk {:.1}/{:.1} GB, Bandwidth {:.1}/{:.1} Mbps",
          cpu_usage, total_cpu_cores, used_memory, total_memory, used_disk, total_disk, used_bandwidth, total_bandwidth);
    SystemInfo {
        cpu_usage,
        total_cpu_cores,
        ram_usage: RamUsage { used: used_memory, total: total_memory },
        disk_usage: DiskUsage { used: used_disk, total: total_disk },
        bandwidth_usage: BandwidthUsage { used: used_bandwidth, total: total_bandwidth },
    }
}

#[tauri::command]
fn get_pod_summary() -> Result<PodSummary, String> {
    info!("Retrieving pod summary");
    let output = Command::new("podman")
        .arg("pod")
        .arg("ls")
        .arg("--format")
        .arg("{{.Status}}")
        .output()
        .map_err(|e| format!("Failed to run podman: {}", e))?;

    if !output.status.success() {
        let error_msg = format!("Podman command failed: {}", String::from_utf8_lossy(&output.stderr));
        error!("{}", error_msg);
        return Err(error_msg);
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut active = 0;
    let mut inactive = 0;

    for line in stdout.lines() {
        let status = line.trim();
        if status.contains("Running") {
            active += 1;
        } else {
            inactive += 1;
        }
    }

    info!("Pod summary retrieved: {} active, {} inactive", active, inactive);
    Ok(PodSummary { active, inactive })
}

#[tauri::command]
fn get_network_stats() -> NetworkStats {
    match get_real_network_stats() {
        Ok(stats) => stats,
        Err(_) => NetworkStats {
            upload: 0.0,
            download: 0.0,
        },
    }
}

#[tauri::command]
async fn get_system_vitals() -> Result<SystemVitals, String> {
    let mut sys = System::new_all();
    sys.refresh_all();

    // CPU usage
    let cpu_usage = {
        sys.refresh_cpu();
        let cpus = sys.cpus();
        if cpus.is_empty() {
            0.0
        } else {
            cpus.iter().map(|cpu| cpu.cpu_usage()).sum::<f32>() / cpus.len() as f32
        }
    };

    // CPU temperature using WMI on Windows
    let cpu_temp = get_cpu_temperature().ok();
    let is_approximate = cpu_temp.is_none();
    let cpu_temp = cpu_temp.unwrap_or_else(|| {
        // Approximate temperature: base 40°C + CPU usage * 0.5
        40.0 + cpu_usage * 0.5
    });

    // RAM usage
    let total_memory = sys.total_memory() as f32 / 1024.0 / 1024.0 / 1024.0; // GB
    let used_memory = sys.used_memory() as f32 / 1024.0 / 1024.0 / 1024.0; // GB
    let ram_usage = RamUsage { used: used_memory, total: total_memory };

    // Disk usage - assuming main disk
    let disks = sysinfo::Disks::new_with_refreshed_list();
    let mut total_disk = 0.0;
    let mut used_disk = 0.0;
    if let Some(disk) = disks.iter().next() {
        total_disk = disk.total_space() as f32 / 1024.0 / 1024.0 / 1024.0; // GB
        used_disk = (disk.total_space() - disk.available_space()) as f32 / 1024.0 / 1024.0 / 1024.0; // GB
    }
    let disk_usage = DiskUsage { used: used_disk, total: total_disk };

    // Battery information using battery crate
    let battery = match BatteryManager::new() {
        Ok(manager) => {
            if let Ok(batteries) = manager.batteries() {
                if let Some(Ok(bat)) = batteries.into_iter().next() {
                    let percentage = (bat.energy().value / bat.energy_full().value) * 100.0;
                    let status = match bat.state() {
                        battery::State::Charging => "Charging",
                        battery::State::Discharging => "Discharging",
                        battery::State::Empty => "Empty",
                        battery::State::Full => "Full",
                        _ => "Unknown",
                    }.to_string();
                    BatteryInfo { percentage: percentage as f32, status }
                } else {
                    BatteryInfo { percentage: 0.0, status: "No battery".to_string() }
                }
            } else {
                BatteryInfo { percentage: 0.0, status: "Error reading battery".to_string() }
            }
        }
        Err(_) => BatteryInfo { percentage: 0.0, status: "Battery manager not available".to_string() },
    };

    // Estimate energy consumption in watt-hours (simplified estimation)
    // Base power + CPU contribution + RAM contribution
    let base_power_wh = 10.0; // Base system power in watts
    let cpu_power_wh = (cpu_usage / 100.0) * 50.0; // CPU power based on usage
    let ram_power_wh = (ram_usage.used / ram_usage.total) * 20.0; // RAM power based on usage
    let energy_consumption_wh = base_power_wh + cpu_power_wh + ram_power_wh;

    Ok(SystemVitals { cpu_temp: Some(cpu_temp), is_approximate, cpu_usage, ram_usage, disk_usage, battery, energy_consumption_wh })
}

fn get_cpu_temperature() -> Result<f32, Box<dyn std::error::Error>> {
    let com_con = COMLibrary::new()?;
    let wmi_con = WMIConnection::new(com_con.into())?;

    let results: Vec<std::collections::HashMap<String, Variant>> = wmi_con.raw_query("SELECT * FROM Win32_TemperatureProbe WHERE Name LIKE '%CPU%'")?;

    if let Some(sensor) = results.into_iter().next() {
        if let Some(Variant::UI4(temp)) = sensor.get("CurrentReading") {
            // WMI temperature is in tenths of degrees Kelvin, convert to Celsius
            let temp_celsius = (*temp as f32 / 10.0) - 273.15;
            return Ok(temp_celsius);
        }
    }

    Err("CPU temperature sensor not found".into())
}

fn get_app_data_dir() -> Result<PathBuf, String> {
    let mut path = env::var("APPDATA")
        .map_err(|_| "APPDATA environment variable not found".to_string())?;
    path.push_str("\\tauri-app");
    let path = PathBuf::from(path);
    if !path.exists() {
        fs::create_dir_all(&path).map_err(|e| format!("Failed to create app data directory: {}", e))?;
    }
    Ok(path)
}

fn save_token(token: &str) -> Result<(), String> {
    let mut path = get_app_data_dir()?;
    path.push("token.txt");
    let encrypted = encrypt_data(token)?;
    fs::write(path, encrypted).map_err(|e| format!("Failed to save token: {}", e))
}

fn save_jwt(jwt: &str) -> Result<(), String> {
    let mut path = get_app_data_dir()?;
    path.push("jwt.txt");
    let encrypted = encrypt_data(jwt)?;
    fs::write(path, encrypted).map_err(|e| format!("Failed to save JWT: {}", e))
}

fn load_jwt() -> Result<String, String> {
    let mut path = get_app_data_dir()?;
    path.push("jwt.txt");
    let encrypted = fs::read(path).map_err(|e| format!("Failed to load JWT: {}", e))?;
    decrypt_data(&encrypted)
}

fn validate_jwt(token: &str) -> Result<Claims, String> {
    let key = DecodingKey::from_secret("your-secret-key".as_ref());
    let validation = Validation::new(Algorithm::HS256);
    decode::<Claims>(token, &key, &validation)
        .map(|data| data.claims)
        .map_err(|e| format!("Invalid JWT: {}", e))
}

fn get_real_network_stats() -> Result<NetworkStats, String> {
    // Use WMI to get network adapter statistics
    let com_con = COMLibrary::new().map_err(|e| format!("COM initialization failed: {}", e))?;
    let wmi_con = WMIConnection::new(com_con.into()).map_err(|e| format!("WMI connection failed: {}", e))?;

    // Query for network adapters that are up and have IP enabled
    let query = r#"
        SELECT BytesReceivedPersec, BytesSentPersec
        FROM Win32_PerfRawData_Tcpip_NetworkInterface
        WHERE BytesReceivedPersec > 0 OR BytesSentPersec > 0
    "#;

    let results: Vec<std::collections::HashMap<String, Variant>> = wmi_con.raw_query(query)
        .map_err(|e| format!("WMI query failed: {}", e))?;

    let mut total_upload = 0u64;
    let mut total_download = 0u64;

    for adapter in results {
        if let (Some(Variant::UI8(recv)), Some(Variant::UI8(sent))) = (
            adapter.get("BytesReceivedPersec"),
            adapter.get("BytesSentPersec")
        ) {
            total_download += *recv;
            total_upload += *sent;
        }
    }

    // Convert bytes per second to Mbps
    let upload = (total_upload as f32 * 8.0) / 1_000_000.0;
    let download = (total_download as f32 * 8.0) / 1_000_000.0;

    Ok(NetworkStats { upload, download })
}

fn get_total_bandwidth() -> Result<f32, String> {
    // Use WMI to get the maximum network adapter speed
    let com_con = COMLibrary::new().map_err(|e| format!("COM initialization failed: {}", e))?;
    let wmi_con = WMIConnection::new(com_con.into()).map_err(|e| format!("WMI connection failed: {}", e))?;

    // Query for network adapters that are connected
    let query = r#"
        SELECT Speed
        FROM Win32_NetworkAdapter
        WHERE NetConnectionStatus = 2 AND Speed IS NOT NULL
    "#;

    let results: Vec<std::collections::HashMap<String, Variant>> = wmi_con.raw_query(query)
        .map_err(|e| format!("WMI query failed: {}", e))?;

    let mut max_speed = 0u64;

    for adapter in results {
        if let Some(Variant::UI8(speed)) = adapter.get("Speed") {
            if *speed > max_speed {
                max_speed = *speed;
            }
        }
    }

    if max_speed == 0 {
        // Fallback to 1 Gbps if no speed detected
        return Ok(1000.0);
    }

    // Convert bits per second to Mbps
    let total_bandwidth = max_speed as f32 / 1_000_000.0;

    Ok(total_bandwidth)
}

fn save_resource_limits(limits: &ResourceLimits) -> Result<(), String> {
    let path = Path::new("resource_limits.json");
    let json = serde_json::to_string(limits).map_err(|e| format!("Failed to serialize limits: {}", e))?;
    fs::write(path, json).map_err(|e| format!("Failed to save limits: {}", e))
}

fn load_resource_limits() -> Result<ResourceLimits, String> {
    let path = Path::new("resource_limits.json");
    if path.exists() {
        let json = fs::read_to_string(path).map_err(|e| format!("Failed to read limits: {}", e))?;
        serde_json::from_str(&json).map_err(|e| format!("Failed to parse limits: {}", e))
    } else {
        // Return default limits
        Ok(ResourceLimits {
            cpu_limit: 80.0,
            ram_limit_gb: 8.0,
            disk_limit_gb: 50.0,
            network_limit_mbps: 100.0,
        })
    }
}

fn apply_resource_limits(limits: &ResourceLimits) -> Result<(), String> {
    info!("Applying resource limits: CPU {:.1}, RAM {:.1} GB, Disk {:.1} GB, Network {:.1} Mbps",
          limits.cpu_limit, limits.ram_limit_gb, limits.disk_limit_gb, limits.network_limit_mbps);

    // Get list of running containers
    let output = Command::new("podman")
        .arg("ps")
        .arg("--format")
        .arg("{{.Names}}")
        .output()
        .map_err(|e| format!("Failed to list containers: {}", e))?;

    if !output.status.success() {
        let error_msg = format!("Podman ps failed: {}", String::from_utf8_lossy(&output.stderr));
        error!("{}", error_msg);
        return Err(error_msg);
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let containers: Vec<&str> = stdout.lines().collect();

    for container in containers {
        if container.is_empty() {
            continue;
        }

        // Apply CPU limit
        let cpu_result = Command::new("podman")
            .arg("update")
            .arg("--cpus")
            .arg(format!("{}", limits.cpu_limit))
            .arg(container)
            .output();

        match cpu_result {
            Ok(output) if output.status.success() => {
                info!("Applied CPU limit {:.1} to container {}", limits.cpu_limit, container);
            }
            Ok(output) => {
                warn!("Failed to apply CPU limit to {}: {}", container, String::from_utf8_lossy(&output.stderr));
            }
            Err(e) => {
                warn!("Error applying CPU limit to {}: {}", container, e);
            }
        }

        // Apply memory limit
        let mem_limit = format!("{}g", limits.ram_limit_gb);
        let mem_result = Command::new("podman")
            .arg("update")
            .arg("--memory")
            .arg(&mem_limit)
            .arg(container)
            .output();

        match mem_result {
            Ok(output) if output.status.success() => {
                info!("Applied memory limit {} to container {}", mem_limit, container);
            }
            Ok(output) => {
                warn!("Failed to apply memory limit to {}: {}", container, String::from_utf8_lossy(&output.stderr));
            }
            Err(e) => {
                warn!("Error applying memory limit to {}: {}", container, e);
            }
        }

        // Note: Podman update doesn't support disk or network limits directly
        // These would need to be set at container creation time or use other mechanisms
        // For now, just log them
        info!("Disk limit {:.1} GB and network limit {:.1} Mbps noted for container {} (not applied via update)",
              limits.disk_limit_gb, limits.network_limit_mbps, container);
    }

    Ok(())
}

fn save_alert_thresholds(thresholds: &AlertThresholds) -> Result<(), String> {
    let path = Path::new("alert_thresholds.json");
    let json = serde_json::to_string(thresholds).map_err(|e| format!("Failed to serialize thresholds: {}", e))?;
    fs::write(path, json).map_err(|e| format!("Failed to save thresholds: {}", e))
}

fn load_alert_thresholds() -> Result<AlertThresholds, String> {
    let path = Path::new("alert_thresholds.json");
    if path.exists() {
        let json = fs::read_to_string(path).map_err(|e| format!("Failed to read thresholds: {}", e))?;
        serde_json::from_str(&json).map_err(|e| format!("Failed to parse thresholds: {}", e))
    } else {
        // Return default thresholds
        Ok(AlertThresholds {
            cpu_threshold: 80.0,
            ram_threshold: 85.0,
            disk_threshold: 90.0,
            temp_threshold: 70.0,
        })
    }
}

async fn check_system_alerts() -> Result<Vec<Alert>, String> {
    info!("Checking system alerts");
    let mut alerts = Vec::new();
    let vitals = get_system_vitals().await.map_err(|e| format!("Failed to get system vitals: {}", e))?;
    let thresholds = load_alert_thresholds()?;

    if vitals.cpu_usage > thresholds.cpu_threshold {
        warn!("CPU alert triggered: {:.1}% > {:.1}%", vitals.cpu_usage, thresholds.cpu_threshold);
        alerts.push(Alert {
            alert_type: "CPU".to_string(),
            message: format!("CPU usage is {:.1}% (threshold: {:.1}%)", vitals.cpu_usage, thresholds.cpu_threshold),
            severity: "Warning".to_string(),
            timestamp: Utc::now().to_rfc3339(),
        });
    }

    let used_ram = vitals.ram_usage.used / vitals.ram_usage.total * 100.0;
    if used_ram > thresholds.ram_threshold {
        warn!("RAM alert triggered: {:.1}% > {:.1}%", used_ram, thresholds.ram_threshold);
        alerts.push(Alert {
            alert_type: "RAM".to_string(),
            message: format!("RAM usage is {:.1}% (threshold: {:.1}%)", used_ram, thresholds.ram_threshold),
            severity: "Warning".to_string(),
            timestamp: Utc::now().to_rfc3339(),
        });
    }

    let used_disk = vitals.disk_usage.used / vitals.disk_usage.total * 100.0;
    if used_disk > thresholds.disk_threshold {
        error!("Disk alert triggered: {:.1}% > {:.1}%", used_disk, thresholds.disk_threshold);
        alerts.push(Alert {
            alert_type: "Disk".to_string(),
            message: format!("Disk usage is {:.1}% (threshold: {:.1}%)", used_disk, thresholds.disk_threshold),
            severity: "Critical".to_string(),
            timestamp: Utc::now().to_rfc3339(),
        });
    }

    if let Some(temp) = vitals.cpu_temp {
        if temp > thresholds.temp_threshold {
            error!("Temperature alert triggered: {:.1}°C > {:.1}°C", temp, thresholds.temp_threshold);
            alerts.push(Alert {
                alert_type: "Temperature".to_string(),
                message: format!("CPU temperature is {:.1}°C (threshold: {:.1}°C)", temp, thresholds.temp_threshold),
                severity: "Critical".to_string(),
                timestamp: Utc::now().to_rfc3339(),
            });
        }
    }

    info!("Alert check completed, {} alerts found", alerts.len());
    Ok(alerts)
}



#[tauri::command]
async fn get_devices() -> Result<Vec<DeviceInfo>, String> {
    // Placeholder: En una implementación real, esto consultaría el backend para obtener dispositivos asociados a la cuenta
    // Por ahora, devolver una lista vacía o simulada
    Ok(vec![])
}

#[tauri::command]
async fn remote_command(device_id: String, command: String) -> Result<String, String> {
    info!("Executing remote command '{}' on device {}", command, device_id);
    // Validate JWT before executing remote command
    let jwt = load_jwt()?;
    let _claims = validate_jwt(&jwt)?;

    // Placeholder: Implementar lógica para enviar comandos remotos al backend
    // Esto requeriría comunicación con el backend para ejecutar comandos en dispositivos remotos
    // For now, simulate a response
    info!("Remote command '{}' executed successfully on device {}", command, device_id);
    Ok(format!("Command '{}' executed on device {}", command, device_id))
}

#[tauri::command]
fn validate_token() -> Result<Claims, String> {
    let jwt = load_jwt()?;
    validate_jwt(&jwt)
}

#[tauri::command]
fn set_resource_limits(limits: ResourceLimits) -> Result<String, String> {
    // Validate JWT before setting limits
    let jwt = load_jwt()?;
    let _claims = validate_jwt(&jwt)?;

    // Save limits to file or apply to system
    save_resource_limits(&limits)?;
    apply_resource_limits(&limits)?;

    Ok("Resource limits set successfully".to_string())
}

#[tauri::command]
fn get_resource_limits() -> Result<ResourceLimits, String> {
    load_resource_limits()
}

#[tauri::command]
fn set_alert_thresholds(thresholds: AlertThresholds) -> Result<String, String> {
    // Validate JWT before setting thresholds
    let jwt = load_jwt()?;
    let _claims = validate_jwt(&jwt)?;

    save_alert_thresholds(&thresholds)?;
    Ok("Alert thresholds set successfully".to_string())
}

#[tauri::command]
fn get_alert_thresholds() -> Result<AlertThresholds, String> {
    load_alert_thresholds()
}

#[tauri::command]
async fn get_active_alerts() -> Result<Vec<Alert>, String> {
    check_system_alerts().await
}

#[tauri::command]
fn create_pod(config: PodConfig) -> Result<String, String> {
    info!("Creating pod with name: {}", config.name);

    // Get system info for validation
    let sys_info = get_system_info();

    // Validate resources
    let available_cpu = sys_info.total_cpu_cores - sys_info.cpu_usage / 100.0 * sys_info.total_cpu_cores; // Approximate available cores
    if config.cpu > available_cpu {
        let error_msg = format!("Requested CPU cores ({:.2}) exceed available cores ({:.2})", config.cpu, available_cpu);
        error!("{}", error_msg);
        return Err(error_msg);
    }

    let available_ram = sys_info.ram_usage.total - sys_info.ram_usage.used;
    let requested_ram_gb = config.ram as f32 / 1024.0; // Convert MB to GB
    if requested_ram_gb > available_ram {
        let error_msg = format!("Requested RAM ({:.2} GB) exceeds available RAM ({:.2} GB)", requested_ram_gb, available_ram);
        error!("{}", error_msg);
        return Err(error_msg);
    }

    let available_disk = sys_info.disk_usage.total - sys_info.disk_usage.used;
    let requested_disk_gb = config.disk as f32; // Already in GB
    if requested_disk_gb > available_disk {
        let error_msg = format!("Requested disk space ({:.2} GB) exceeds available disk space ({:.2} GB)", requested_disk_gb, available_disk);
        error!("{}", error_msg);
        return Err(error_msg);
    }

    // Create pod using podman
    let output = Command::new("podman")
        .arg("pod")
        .arg("create")
        .arg("--name")
        .arg(&config.name)
        .arg("--cpus")
        .arg(format!("{}", config.cpu))
        .arg("--memory")
        .arg(format!("{}m", config.ram))
        .output()
        .map_err(|e| format!("Failed to run podman pod create: {}", e))?;

    if !output.status.success() {
        let error_msg = format!("Podman pod create failed: {}", String::from_utf8_lossy(&output.stderr));
        error!("{}", error_msg);
        return Err(error_msg);
    }

    info!("Pod '{}' created successfully", config.name);
    Ok(format!("Pod '{}' created successfully", config.name))
}

#[tauri::command]
fn list_pods() -> Result<Vec<PodInfo>, String> {
    info!("Listing pods");

    // Removed JWT validation for local pod listing

    let output = Command::new("podman")
        .arg("pod")
        .arg("ls")
        .arg("--format")
        .arg("{{.Id}}\\t{{.Name}}\\t{{.Status}}\\t{{.Created}}")
        .output()
        .map_err(|e| format!("Failed to run podman pod ls: {}", e))?;

    if !output.status.success() {
        let error_msg = format!("Podman pod ls failed: {}", String::from_utf8_lossy(&output.stderr));
        error!("{}", error_msg);
        return Err(error_msg);
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut pods = Vec::new();

    for line in stdout.lines() {
        let parts: Vec<&str> = line.split('\t').collect();
        if parts.len() >= 4 {
            pods.push(PodInfo {
                id: parts[0].to_string(),
                name: parts[1].to_string(),
                status: parts[2].to_string(),
                created: parts[3].to_string(),
                cpu: 0.0, // Would need to inspect pod to get actual limits
                ram: 0,
                disk: 0,
                bandwidth_limit: "".to_string(),
            });
        }
    }

    info!("Listed {} pods", pods.len());
    Ok(pods)
}

#[tauri::command]
fn update_pod(pod_id: String, config: PodConfig) -> Result<String, String> {
    info!("Updating pod {} with name: {}", pod_id, config.name);

    // Validate JWT
    let jwt = load_jwt()?;
    let _claims = validate_jwt(&jwt)?;

    // Stop the pod first
    let stop_output = Command::new("podman")
        .arg("pod")
        .arg("stop")
        .arg(&pod_id)
        .output();

    if let Ok(output) = stop_output {
        if !output.status.success() {
            warn!("Failed to stop pod {}: {}", pod_id, String::from_utf8_lossy(&output.stderr));
        }
    }

    // Update pod resources
    let update_output = Command::new("podman")
        .arg("pod")
        .arg("update")
        .arg("--cpus")
        .arg(format!("{}", config.cpu))
        .arg("--memory")
        .arg(format!("{}m", config.ram))
        .arg(&pod_id)
        .output()
        .map_err(|e| format!("Failed to run podman pod update: {}", e))?;

    if !update_output.status.success() {
        let error_msg = format!("Podman pod update failed: {}", String::from_utf8_lossy(&update_output.stderr));
        error!("{}", error_msg);
        return Err(error_msg);
    }

    // Start the pod again
    let start_output = Command::new("podman")
        .arg("pod")
        .arg("start")
        .arg(&pod_id)
        .output();

    if let Ok(output) = start_output {
        if !output.status.success() {
            warn!("Failed to start pod {}: {}", pod_id, String::from_utf8_lossy(&output.stderr));
        }
    }

    info!("Pod '{}' updated successfully", config.name);
    Ok(format!("Pod '{}' updated successfully", config.name))
}

#[tauri::command]
fn start_pod(pod_id: String) -> Result<String, String> {
    info!("Starting pod: {}", pod_id);

    // Validate JWT
    let jwt = load_jwt()?;
    let _claims = validate_jwt(&jwt)?;

    let output = Command::new("podman")
        .arg("pod")
        .arg("start")
        .arg(&pod_id)
        .output()
        .map_err(|e| format!("Failed to run podman pod start: {}", e))?;

    if !output.status.success() {
        let error_msg = format!("Podman pod start failed: {}", String::from_utf8_lossy(&output.stderr));
        error!("{}", error_msg);
        return Err(error_msg);
    }

    info!("Pod '{}' started successfully", pod_id);
    Ok(format!("Pod '{}' started successfully", pod_id))
}

#[tauri::command]
fn stop_pod(pod_id: String) -> Result<String, String> {
    info!("Stopping pod: {}", pod_id);

    // Validate JWT
    let jwt = load_jwt()?;
    let _claims = validate_jwt(&jwt)?;

    let output = Command::new("podman")
        .arg("pod")
        .arg("stop")
        .arg(&pod_id)
        .output()
        .map_err(|e| format!("Failed to run podman pod stop: {}", e))?;

    if !output.status.success() {
        let error_msg = format!("Podman pod stop failed: {}", String::from_utf8_lossy(&output.stderr));
        error!("{}", error_msg);
        return Err(error_msg);
    }

    info!("Pod '{}' stopped successfully", pod_id);
    Ok(format!("Pod '{}' stopped successfully", pod_id))
}

#[tauri::command]
fn delete_pod(pod_id: String) -> Result<String, String> {
    info!("Deleting pod: {}", pod_id);

    // Validate JWT
    let jwt = load_jwt()?;
    let _claims = validate_jwt(&jwt)?;

    let output = Command::new("podman")
        .arg("pod")
        .arg("rm")
        .arg("-f")
        .arg(&pod_id)
        .output()
        .map_err(|e| format!("Failed to run podman pod rm: {}", e))?;

    if !output.status.success() {
        let error_msg = format!("Podman pod rm failed: {}", String::from_utf8_lossy(&output.stderr));
        error!("{}", error_msg);
        return Err(error_msg);
    }

    info!("Pod '{}' deleted successfully", pod_id);
    Ok(format!("Pod '{}' deleted successfully", pod_id))
}

async fn websocket_listener(cancellation_token: CancellationToken) {
    let mut join_set = JoinSet::new();

    let socket = match ClientBuilder::new("http://localhost:3003")
        .namespace("/")
        .on("dockerfile-config", |payload: Payload, _| {
            match payload {
                Payload::Text(data) => {
                    if let Ok(json_str) = serde_json::to_string(&data) {
                        if let Ok(config) = serde_json::from_str::<DockerfileConfig>(&json_str) {
                            info!("Received Dockerfile config: {:?}", config);
                            // Spawn task to handle config
                            join_set.spawn(async move {
                                if let Err(e) = handle_dockerfile_config(config).await {
                                    error!("Error handling Dockerfile config: {}", e);
                                }
                            });
                        }
                    }
                }
                Payload::Binary(data) => {
                    if let Ok(json_str) = String::from_utf8(data.to_vec()) {
                        if let Ok(config) = serde_json::from_str::<DockerfileConfig>(&json_str) {
                            info!("Received Dockerfile config: {:?}", config);
                            // Spawn task to handle config
                            join_set.spawn(async move {
                                if let Err(e) = handle_dockerfile_config(config).await {
                                    error!("Error handling Dockerfile config: {}", e);
                                }
                            });
                        }
                    }
                }
                _ => {
                    error!("Unexpected payload type for dockerfile-config");
                }
            }
        })
        .on("connect", |_, _| {
            info!("Connected to Socket.io server");
        })
        .on("disconnect", |_, _| {
            info!("Disconnected from Socket.io server");
        })
        .on("error", |payload: Payload, _| {
            error!("Socket.io error: {:?}", payload);
        })
        .connect() {
        Ok(client) => client,
        Err(e) => {
            error!("Failed to connect to Socket.io: {}", e);
            return;
        }
    };

    // Keep the connection alive until cancellation
    tokio::select! {
        _ = cancellation_token.cancelled() => {
            info!("Shutdown signal received, closing websocket connection");
            // Abort all spawned tasks
            join_set.abort_all();
            // Drop the socket to close the connection
            drop(socket);
        }
        _ = async {
            loop {
                // Clean up completed tasks
                while let Some(_) = join_set.try_join_next().ok().flatten() {}
                tokio::time::sleep(tokio::time::Duration::from_secs(1)).await;
            }
        } => {}
    }
}

async fn handle_dockerfile_config(config: DockerfileConfig) -> Result<(), String> {
    // Generate Dockerfile content
    let mut dockerfile_content = format!("FROM {}\n", config.base_image);

    if let Some(workdir) = &config.workdir {
        dockerfile_content.push_str(&format!("WORKDIR {}\n", workdir));
    }

    if let Some(commands) = &config.commands {
        for cmd in commands {
            dockerfile_content.push_str(&format!("{}\n", cmd));
        }
    }

    if let Some(env) = &config.env {
        for (key, value) in env {
            dockerfile_content.push_str(&format!("ENV {}={}\n", key, value));
        }
    }

    if let Some(volumes) = &config.volumes {
        for vol in volumes {
            dockerfile_content.push_str(&format!("VOLUME {}\n", vol));
        }
    }

    if let Some(ports) = &config.ports {
        for port in ports {
            dockerfile_content.push_str(&format!("EXPOSE {}\n", port));
        }
    }

    if let Some(cmd) = &config.cmd {
        dockerfile_content.push_str(&format!("CMD {}\n", cmd.join(" ")));
    }

    // Save Dockerfile to temp file
    let dockerfile_path = Path::new("Dockerfile");
    tokio::fs::write(dockerfile_path, dockerfile_content).await.map_err(|e| format!("Failed to write Dockerfile: {}", e))?;

    // Build image
    let image_name = format!("test-{}", config.config_type);
    let build_output = tokio::process::Command::new("podman")
        .arg("build")
        .arg("-t")
        .arg(&image_name)
        .arg(".")
        .output()
        .await
        .map_err(|e| format!("Failed to build image: {}", e))?;

    if !build_output.status.success() {
        return Err(format!("Podman build failed: {}", String::from_utf8_lossy(&build_output.stderr)));
    }

    // Create pod (delete if exists first)
    let pod_name = "test-pod";
    let _ = tokio::process::Command::new("podman")
        .arg("pod")
        .arg("rm")
        .arg("-f")
        .arg(pod_name)
        .output()
        .await; // Ignore errors if pod doesn't exist

    let pod_create_output = tokio::process::Command::new("podman")
        .arg("pod")
        .arg("create")
        .arg("--name")
        .arg(pod_name)
        .output()
        .await
        .map_err(|e| format!("Failed to create pod: {}", e))?;

    if !pod_create_output.status.success() {
        return Err(format!("Podman pod create failed: {}", String::from_utf8_lossy(&pod_create_output.stderr)));
    }

    // Run container in pod
    let container_name = format!("{}-container", config.config_type);
    let run_output = tokio::process::Command::new("podman")
        .arg("run")
        .arg("-d")
        .arg("--pod")
        .arg(pod_name)
        .arg("--name")
        .arg(&container_name)
        .arg(&image_name)
        .output()
        .await
        .map_err(|e| format!("Failed to run container: {}", e))?;

    if !run_output.status.success() {
        return Err(format!("Podman run failed: {}", String::from_utf8_lossy(&run_output.stderr)));
    }

    info!("Successfully created pod '{}' with container '{}'", pod_name, container_name);
    Ok(())
}

fn main() {
    env_logger::init();
    info!("Starting Tauri application");

    tauri::Builder::default()
        .setup(|app| {
            podman_setup::ensure_podman_is_ready()?;
            info!("Podman setup completed");

            // Create cancellation token for websocket listener
            let cancellation_token = CancellationToken::new();

            // Store cancellation token in app state
            app.manage(Arc::new(Mutex::new(cancellation_token.clone())));

            // Start WebSocket listener in background
            tauri::async_runtime::spawn(async move {
                websocket_listener(cancellation_token).await;
            });

            Ok(())
        })
        .on_window_event(|window, event| {
            if let tauri::WindowEvent::Destroyed = event {
                // Cancel websocket listener when window is destroyed
                let app_handle = window.app_handle();
                if let Some(state) = app_handle.try_state::<Arc<Mutex<CancellationToken>>>() {
                    let state_clone = Arc::clone(&state);
                    tauri::async_runtime::spawn(async move {
                        let cancellation_token = state_clone.lock().await;
                        cancellation_token.cancel();
                    });
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            login,
            register,
            get_system_info,
            get_pod_summary,
            get_network_stats,
            get_system_vitals,
            get_devices,
            remote_command,
            validate_token,
            set_resource_limits,
            get_resource_limits,
            set_alert_thresholds,
            get_alert_thresholds,
            get_active_alerts,
            create_pod,
            list_pods,
            update_pod,
            start_pod,
            stop_pod,
            delete_pod
        ]) // Registra los comandos
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
