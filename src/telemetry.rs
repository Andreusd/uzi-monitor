use crate::config::{EnergyConfig, TelemetryConfig};
use crate::tls::{detect_lan_ip, local_hostname};
use nix::sys::statvfs::statvfs;
use serde::Serialize;
use std::collections::{HashMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Serialize)]
pub struct TelemetrySnapshot {
    pub ts: u64,
    pub hostname: String,
    pub lan_ip: String,
    pub uptime_secs: u64,
    pub load_avg: [f32; 3],
    pub cpu: CpuMetrics,
    pub memory: MemoryMetrics,
    pub gpu: Option<GpuMetrics>,
    pub temps: TempMetrics,
    pub power: PowerMetrics,
    pub disks: Vec<DiskMetrics>,
    pub disk_io: DiskIoMetrics,
    pub network: Vec<NetMetrics>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CpuMetrics {
    pub model: String,
    pub usage_pct: f32,
    pub cores_pct: Vec<f32>,
    pub avg_mhz: u32,
    pub max_mhz: u32,
    pub processes: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct MemoryMetrics {
    pub total_mb: u64,
    pub used_mb: u64,
    pub available_mb: u64,
    pub cached_mb: u64,
    pub used_pct: f32,
    pub swap_total_mb: u64,
    pub swap_used_mb: u64,
    pub swap_pct: f32,
}

#[derive(Debug, Clone, Serialize)]
pub struct GpuMetrics {
    pub name: String,
    pub cur_mhz: u32,
    pub act_mhz: u32,
    pub min_mhz: u32,
    pub max_mhz: u32,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct TempMetrics {
    pub cpu_package_c: Option<f32>,
    pub cpu_cores_c: Vec<f32>,
    pub nvme_composite_c: Option<f32>,
    pub nvme_nand_c: Option<f32>,
    pub nvme_ctrl_c: Option<f32>,
    pub pch_c: Option<f32>,
    pub max_c: f32,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct PowerMetrics {
    pub rapl_available: bool,
    pub psys_w: Option<f32>,
    pub package_w: Option<f32>,
    pub core_w: Option<f32>,
    pub uncore_w: Option<f32>,
    pub dram_w: Option<f32>,
    pub display_w: Option<f32>,
    pub display_source: String,
    pub ac_online: Option<bool>,
    pub battery: Option<BatteryMetrics>,
    pub peripherals: Vec<PeripheralBattery>,
}

#[derive(Debug, Clone, Serialize)]
pub struct BatteryMetrics {
    pub capacity_pct: u32,
    pub status: String,
    pub health_pct: Option<f32>,
    pub energy_wh: Option<f32>,
    pub full_wh: Option<f32>,
    pub power_w: Option<f32>,
    pub voltage_v: Option<f32>,
    pub model: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct PeripheralBattery {
    pub name: String,
    pub capacity_pct: Option<u32>,
    pub status: String,
    pub online: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct DiskMetrics {
    pub mount: String,
    pub label: String,
    pub fs_type: String,
    pub total_gb: f32,
    pub used_gb: f32,
    pub free_gb: f32,
    pub used_pct: f32,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct DiskIoMetrics {
    pub read_mbs: f32,
    pub write_mbs: f32,
}

#[derive(Debug, Clone, Serialize)]
pub struct NetMetrics {
    pub iface: String,
    pub kind: String,
    pub up: bool,
    pub rx_kbs: f32,
    pub tx_kbs: f32,
    pub rx_total_gb: f32,
    pub tx_total_gb: f32,
}

#[derive(Debug, Clone, Serialize)]
pub struct HistoryPoint {
    pub ts: u64,
    pub cpu_pct: f32,
    pub ram_pct: f32,
    pub cpu_temp_c: Option<f32>,
    pub nvme_temp_c: Option<f32>,
    pub power_w: Option<f32>,
    pub net_rx_kbs: f32,
    pub net_tx_kbs: f32,
}

#[derive(Debug, Clone, Serialize)]
pub struct EnergyStats {
    pub samples: usize,
    pub window_hours: f32,
    pub avg_sensor_w: Option<f32>,
    pub min_sensor_w: Option<f32>,
    pub max_sensor_w: Option<f32>,
    pub avg_wall_w: Option<f32>,
    pub tracked_wh: f32,
    pub daily_kwh: Option<f32>,
    pub monthly_kwh: Option<f32>,
    pub monthly_cost_brl: Option<f32>,
    pub kwh_price_brl: f32,
    pub psu_efficiency: f32,
    pub base_overhead_w: f32,
}

#[derive(Debug, Clone, Copy)]
struct CpuTimes {
    total: u64,
    idle: u64,
}

#[derive(Debug, Clone)]
struct RaplZone {
    name: String,
    energy_path: PathBuf,
    max_range_uj: u64,
}

struct CollectorInner {
    hostname: String,
    cpu_model: String,
    prev_cpu_total: Option<CpuTimes>,
    prev_cpu_cores: Vec<CpuTimes>,
    prev_rapl: HashMap<String, (u64, Instant)>,
    rapl_zones: Vec<RaplZone>,
    prev_net: HashMap<String, (u64, u64, Instant)>,
    prev_disk_sectors: Option<(u64, u64, Instant)>,
    drm_card_dir: Option<PathBuf>,
    latest: Option<TelemetrySnapshot>,
    history: VecDeque<HistoryPoint>,
    max_history: usize,
}

pub struct TelemetryStore {
    inner: Mutex<CollectorInner>,
}

impl TelemetryStore {
    pub fn new(cfg: &TelemetryConfig) -> Arc<Self> {
        let hostname = local_hostname();
        let cpu_model = read_cpu_model();
        let rapl_zones = discover_rapl_zones();
        let drm_card_dir = discover_i915_card();

        let store = Arc::new(Self {
            inner: Mutex::new(CollectorInner {
                hostname,
                cpu_model,
                prev_cpu_total: None,
                prev_cpu_cores: Vec::new(),
                prev_rapl: HashMap::new(),
                rapl_zones,
                prev_net: HashMap::new(),
                prev_disk_sectors: None,
                drm_card_dir,
                latest: None,
                history: VecDeque::with_capacity(cfg.history_max_points),
                max_history: cfg.history_max_points,
            }),
        });

        // Prime initial delta counters (CPU/RAPL/Net)
        let _ = store.sample(false);
        store
    }

    /// Takes a fresh telemetry snapshot. When `record_history` is true, appends to the ring buffer.
    pub fn sample(&self, record_history: bool) -> TelemetrySnapshot {
        let mut guard = self.inner.lock().unwrap();
        let inner = &mut *guard;
        let now = Instant::now();
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        let (usage_pct, cores_pct) = sample_cpu(&mut inner.prev_cpu_total, &mut inner.prev_cpu_cores);
        let (avg_mhz, max_mhz) = read_cpu_freqs();
        let processes = count_processes();
        let uptime_secs = read_uptime();
        let load_avg = read_loadavg();
        let memory = read_memory();
        let gpu = inner.drm_card_dir.as_deref().and_then(read_i915_gpu);
        let temps = read_temps();
        let power = sample_power(&inner.rapl_zones, &mut inner.prev_rapl, now);
        let disks = read_disks();
        let disk_io = sample_disk_io(&mut inner.prev_disk_sectors, now);
        let network = sample_network(&mut inner.prev_net, now);
        let lan_ip = detect_lan_ip().unwrap_or_else(|| "127.0.0.1".to_string());

        let snap = TelemetrySnapshot {
            ts,
            hostname: inner.hostname.clone(),
            lan_ip,
            uptime_secs,
            load_avg,
            cpu: CpuMetrics {
                model: inner.cpu_model.clone(),
                usage_pct,
                cores_pct,
                avg_mhz,
                max_mhz,
                processes,
            },
            memory,
            gpu,
            temps,
            power,
            disks,
            disk_io,
            network,
        };

        if record_history {
            let (rx_sum, tx_sum) = snap
                .network
                .iter()
                .fold((0.0_f32, 0.0_f32), |acc, n| (acc.0 + n.rx_kbs, acc.1 + n.tx_kbs));
            let pt = HistoryPoint {
                ts,
                cpu_pct: round1(snap.cpu.usage_pct),
                ram_pct: round1(snap.memory.used_pct),
                cpu_temp_c: snap.temps.cpu_package_c.map(round1),
                nvme_temp_c: snap
                    .temps
                    .nvme_ctrl_c
                    .or(snap.temps.nvme_composite_c)
                    .map(round1),
                power_w: snap.power.display_w.map(round1),
                net_rx_kbs: round1(rx_sum),
                net_tx_kbs: round1(tx_sum),
            };
            if inner.history.len() >= inner.max_history {
                inner.history.pop_front();
            }
            inner.history.push_back(pt);
        }

        inner.latest = Some(snap.clone());
        snap
    }

    pub fn latest(&self) -> TelemetrySnapshot {
        let existing = self.inner.lock().unwrap().latest.clone();
        match existing {
            Some(s) => s,
            None => self.sample(false),
        }
    }

    pub fn history(&self) -> Vec<HistoryPoint> {
        self.inner.lock().unwrap().history.iter().cloned().collect()
    }

    pub fn energy_stats(&self, cfg: &EnergyConfig) -> EnergyStats {
        let guard = self.inner.lock().unwrap();
        let eff = cfg.psu_efficiency.clamp(0.5, 1.0);
        let overhead = cfg.base_overhead_w.max(0.0);

        let mut power_pts: Vec<(u64, f32)> = guard
            .history
            .iter()
            .filter_map(|p| p.power_w.map(|w| (p.ts, w)))
            .collect();

        if power_pts.is_empty() {
            if let Some(ref snap) = guard.latest {
                if let Some(w) = snap.power.display_w {
                    power_pts.push((snap.ts, w));
                }
            }
        }

        if power_pts.is_empty() {
            return EnergyStats {
                samples: 0,
                window_hours: 0.0,
                avg_sensor_w: None,
                min_sensor_w: None,
                max_sensor_w: None,
                avg_wall_w: None,
                tracked_wh: 0.0,
                daily_kwh: None,
                monthly_kwh: None,
                monthly_cost_brl: None,
                kwh_price_brl: cfg.kwh_price_brl,
                psu_efficiency: eff,
                base_overhead_w: overhead,
            };
        }

        let samples = power_pts.len();
        let mut sum_w = 0.0_f64;
        let mut min_w = f32::MAX;
        let mut max_w = f32::MIN;
        let mut tracked_wh = 0.0_f64;

        for (i, &(_, w)) in power_pts.iter().enumerate() {
            sum_w += w as f64;
            min_w = min_w.min(w);
            max_w = max_w.max(w);
            if i > 0 {
                let dt_secs = power_pts[i].0.saturating_sub(power_pts[i - 1].0).min(120);
                let prev_w = power_pts[i - 1].1;
                let wall_avg = (((prev_w + w) * 0.5) + overhead) / eff;
                tracked_wh += (wall_avg as f64) * (dt_secs as f64 / 3600.0);
            }
        }

        let avg_sensor = (sum_w / samples as f64) as f32;
        let avg_wall = (avg_sensor + overhead) / eff;
        let span_secs = power_pts
            .last()
            .zip(power_pts.first())
            .map(|(a, b)| a.0.saturating_sub(b.0))
            .unwrap_or(0);
        let window_hours = ((span_secs as f64 / 3600.0) * 100.0).round() as f32 / 100.0;
        let daily_kwh = (avg_wall * 24.0) / 1000.0;
        let monthly_kwh = daily_kwh * 30.0;
        let monthly_cost_brl = monthly_kwh * cfg.kwh_price_brl;

        EnergyStats {
            samples,
            window_hours,
            avg_sensor_w: Some(round1(avg_sensor)),
            min_sensor_w: Some(round1(min_w)),
            max_sensor_w: Some(round1(max_w)),
            avg_wall_w: Some(round1(avg_wall)),
            tracked_wh: (tracked_wh * 100.0).round() as f32 / 100.0,
            daily_kwh: Some((daily_kwh * 100.0).round() as f32 / 100.0),
            monthly_kwh: Some((monthly_kwh * 10.0).round() as f32 / 10.0),
            monthly_cost_brl: Some((monthly_cost_brl * 100.0).round() as f32 / 100.0),
            kwh_price_brl: cfg.kwh_price_brl,
            psu_efficiency: eff,
            base_overhead_w: overhead,
        }
    }
}

fn round1(v: f32) -> f32 {
    (v * 10.0).round() / 10.0
}

fn read_cpu_model() -> String {
    if let Ok(raw) = fs::read_to_string("/proc/cpuinfo") {
        for line in raw.lines() {
            if let Some(rest) = line.strip_prefix("model name") {
                if let Some((_, val)) = rest.split_once(':') {
                    return val.trim().to_string();
                }
            }
        }
    }
    "Unknown CPU".to_string()
}

fn parse_cpu_line(line: &str) -> Option<CpuTimes> {
    let mut parts = line.split_whitespace();
    let _label = parts.next()?;
    let nums: Vec<u64> = parts.filter_map(|p| p.parse::<u64>().ok()).collect();
    if nums.len() < 4 {
        return None;
    }
    let idle = nums[3] + nums.get(4).copied().unwrap_or(0);
    let total: u64 = nums.iter().sum();
    Some(CpuTimes { total, idle })
}

fn cpu_delta_pct(prev: Option<CpuTimes>, curr: CpuTimes) -> f32 {
    let Some(p) = prev else {
        return 0.0;
    };
    let dt = curr.total.saturating_sub(p.total);
    let di = curr.idle.saturating_sub(p.idle);
    if dt == 0 {
        return 0.0;
    }
    let busy = dt.saturating_sub(di) as f32;
    ((busy / dt as f32) * 100.0).clamp(0.0, 100.0)
}

fn sample_cpu(prev_total: &mut Option<CpuTimes>, prev_cores: &mut Vec<CpuTimes>) -> (f32, Vec<f32>) {
    let Ok(raw) = fs::read_to_string("/proc/stat") else {
        return (0.0, Vec::new());
    };
    let mut total_pct = 0.0;
    let mut curr_cores = Vec::new();
    let mut cores_pct = Vec::new();

    for line in raw.lines() {
        if line.starts_with("cpu ") {
            if let Some(curr) = parse_cpu_line(line) {
                total_pct = round1(cpu_delta_pct(*prev_total, curr));
                *prev_total = Some(curr);
            }
        } else if line.starts_with("cpu") {
            if let Some(curr) = parse_cpu_line(line) {
                let idx = curr_cores.len();
                let pct = cpu_delta_pct(prev_cores.get(idx).copied(), curr);
                cores_pct.push(round1(pct));
                curr_cores.push(curr);
            }
        } else {
            break;
        }
    }
    *prev_cores = curr_cores;
    (total_pct, cores_pct)
}

fn read_cpu_freqs() -> (u32, u32) {
    let mut sum_khz = 0u64;
    let mut max_khz = 0u64;
    let mut count = 0u64;
    if let Ok(entries) = fs::read_dir("/sys/devices/system/cpu") {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let s = name.to_string_lossy();
            if !s.starts_with("cpu") || !s[3..].chars().all(|c| c.is_ascii_digit()) {
                continue;
            }
            let p = entry.path().join("cpufreq/scaling_cur_freq");
            if let Ok(val) = fs::read_to_string(p) {
                if let Ok(khz) = val.trim().parse::<u64>() {
                    sum_khz += khz;
                    max_khz = max_khz.max(khz);
                    count += 1;
                }
            }
        }
    }
    if count == 0 {
        return (0, 0);
    }
    (((sum_khz / count) / 1000) as u32, (max_khz / 1000) as u32)
}

fn count_processes() -> u32 {
    fs::read_dir("/proc")
        .map(|rd| {
            rd.flatten()
                .filter(|e| {
                    e.file_name()
                        .to_string_lossy()
                        .chars()
                        .all(|c| c.is_ascii_digit())
                })
                .count() as u32
        })
        .unwrap_or(0)
}

fn read_uptime() -> u64 {
    fs::read_to_string("/proc/uptime")
        .ok()
        .and_then(|s| s.split_whitespace().next()?.parse::<f64>().ok())
        .map(|f| f as u64)
        .unwrap_or(0)
}

fn read_loadavg() -> [f32; 3] {
    let Ok(raw) = fs::read_to_string("/proc/loadavg") else {
        return [0.0, 0.0, 0.0];
    };
    let mut it = raw.split_whitespace();
    let a = it.next().and_then(|s| s.parse::<f32>().ok()).unwrap_or(0.0);
    let b = it.next().and_then(|s| s.parse::<f32>().ok()).unwrap_or(0.0);
    let c = it.next().and_then(|s| s.parse::<f32>().ok()).unwrap_or(0.0);
    [a, b, c]
}

fn read_memory() -> MemoryMetrics {
    let mut kv: HashMap<&str, u64> = HashMap::new();
    let raw = fs::read_to_string("/proc/meminfo").unwrap_or_default();
    for line in raw.lines() {
        if let Some((k, rest)) = line.split_once(':') {
            if let Some(num) = rest.split_whitespace().next().and_then(|s| s.parse::<u64>().ok()) {
                kv.insert(k, num);
            }
        }
    }
    let total_kb = kv.get("MemTotal").copied().unwrap_or(0);
    let avail_kb = kv.get("MemAvailable").copied().unwrap_or(0);
    let cached_kb = kv.get("Cached").copied().unwrap_or(0) + kv.get("Buffers").copied().unwrap_or(0);
    let used_kb = total_kb.saturating_sub(avail_kb);
    let swap_total_kb = kv.get("SwapTotal").copied().unwrap_or(0);
    let swap_free_kb = kv.get("SwapFree").copied().unwrap_or(0);
    let swap_used_kb = swap_total_kb.saturating_sub(swap_free_kb);

    let used_pct = if total_kb > 0 {
        round1((used_kb as f32 / total_kb as f32) * 100.0)
    } else {
        0.0
    };
    let swap_pct = if swap_total_kb > 0 {
        round1((swap_used_kb as f32 / swap_total_kb as f32) * 100.0)
    } else {
        0.0
    };

    MemoryMetrics {
        total_mb: total_kb / 1024,
        used_mb: used_kb / 1024,
        available_mb: avail_kb / 1024,
        cached_mb: cached_kb / 1024,
        used_pct,
        swap_total_mb: swap_total_kb / 1024,
        swap_used_mb: swap_used_kb / 1024,
        swap_pct,
    }
}

fn discover_i915_card() -> Option<PathBuf> {
    let rd = fs::read_dir("/sys/class/drm").ok()?;
    for entry in rd.flatten() {
        let p = entry.path();
        if p.join("gt_cur_freq_mhz").exists() {
            return Some(p);
        }
    }
    None
}

fn read_u32_file(path: &Path) -> Option<u32> {
    fs::read_to_string(path).ok()?.trim().parse::<u32>().ok()
}

fn read_u64_file(path: &Path) -> Option<u64> {
    fs::read_to_string(path).ok()?.trim().parse::<u64>().ok()
}

fn read_i915_gpu(dir: &Path) -> Option<GpuMetrics> {
    let cur_mhz = read_u32_file(&dir.join("gt_cur_freq_mhz"))?;
    let act_mhz = read_u32_file(&dir.join("gt_act_freq_mhz")).unwrap_or(cur_mhz);
    let min_mhz = read_u32_file(&dir.join("gt_min_freq_mhz")).unwrap_or(0);
    let max_mhz = read_u32_file(&dir.join("gt_max_freq_mhz")).unwrap_or(0);
    Some(GpuMetrics {
        name: "Intel UHD i915".to_string(),
        cur_mhz,
        act_mhz,
        min_mhz,
        max_mhz,
    })
}

fn read_temps() -> TempMetrics {
    let mut out = TempMetrics::default();
    let Ok(entries) = fs::read_dir("/sys/class/hwmon") else {
        return out;
    };

    for entry in entries.flatten() {
        let dir = entry.path();
        let name = fs::read_to_string(dir.join("name"))
            .map(|s| s.trim().to_string())
            .unwrap_or_default();

        match name.as_str() {
            "coretemp" => {
                for idx in 1..=16 {
                    let input_p = dir.join(format!("temp{idx}_input"));
                    let Ok(mc_str) = fs::read_to_string(&input_p) else {
                        continue;
                    };
                    let Ok(mc) = mc_str.trim().parse::<f32>() else {
                        continue;
                    };
                    let c = round1(mc / 1000.0);
                    let label = fs::read_to_string(dir.join(format!("temp{idx}_label")))
                        .map(|s| s.trim().to_string())
                        .unwrap_or_default();
                    if label.starts_with("Package") || idx == 1 {
                        out.cpu_package_c = Some(c);
                    } else {
                        out.cpu_cores_c.push(c);
                    }
                    out.max_c = out.max_c.max(c);
                }
            }
            "nvme" => {
                for idx in 1..=6 {
                    let input_p = dir.join(format!("temp{idx}_input"));
                    let Ok(mc_str) = fs::read_to_string(&input_p) else {
                        continue;
                    };
                    let Ok(mc) = mc_str.trim().parse::<f32>() else {
                        continue;
                    };
                    let c = round1(mc / 1000.0);
                    let label = fs::read_to_string(dir.join(format!("temp{idx}_label")))
                        .map(|s| s.trim().to_string())
                        .unwrap_or_default();
                    match label.as_str() {
                        "Composite" => out.nvme_composite_c = Some(c),
                        "Sensor 1" => out.nvme_nand_c = Some(c),
                        "Sensor 2" => out.nvme_ctrl_c = Some(c),
                        _ if idx == 1 && out.nvme_composite_c.is_none() => {
                            out.nvme_composite_c = Some(c)
                        }
                        _ => {}
                    }
                    out.max_c = out.max_c.max(c);
                }
            }
            "pch_skylake" | "pch_cannonlake" | "pch_cometlake" | "acpitz" => {
                if out.pch_c.is_none() {
                    if let Ok(mc_str) = fs::read_to_string(dir.join("temp1_input")) {
                        if let Ok(mc) = mc_str.trim().parse::<f32>() {
                            let c = round1(mc / 1000.0);
                            out.pch_c = Some(c);
                            out.max_c = out.max_c.max(c);
                        }
                    }
                }
            }
            _ => {}
        }
    }

    out
}

fn discover_rapl_zones() -> Vec<RaplZone> {
    let mut zones = Vec::new();
    let Ok(entries) = fs::read_dir("/sys/class/powercap") else {
        return zones;
    };
    for entry in entries.flatten() {
        let dir = entry.path();
        let fname = entry.file_name().to_string_lossy().to_string();
        if !fname.starts_with("intel-rapl:") {
            continue;
        }
        let energy_path = dir.join("energy_uj");
        if !energy_path.exists() {
            continue;
        }
        let name = fs::read_to_string(dir.join("name"))
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|_| fname.clone());
        let max_range_uj = read_u64_file(&dir.join("max_energy_range_uj")).unwrap_or(u64::MAX);
        zones.push(RaplZone {
            name,
            energy_path,
            max_range_uj,
        });
    }
    zones
}

fn sample_power(
    zones: &[RaplZone],
    prev_rapl: &mut HashMap<String, (u64, Instant)>,
    now: Instant,
) -> PowerMetrics {
    let mut out = PowerMetrics::default();

    // 1. Intel RAPL counters (instantaneous Watts via microjoule delta)
    for z in zones {
        if let Some(curr_uj) = read_u64_file(&z.energy_path) {
            out.rapl_available = true;
            if let Some((prev_uj, prev_t)) = prev_rapl.get(&z.name).copied() {
                let dt = now.saturating_duration_since(prev_t).as_secs_f64();
                if dt >= 0.2 {
                    let delta_uj = if curr_uj >= prev_uj {
                        curr_uj - prev_uj
                    } else {
                        z.max_range_uj.saturating_sub(prev_uj) + curr_uj
                    };
                    let watts = round1(((delta_uj as f64 / 1_000_000.0) / dt) as f32);
                    if watts >= 0.0 && watts < 250.0 {
                        match z.name.as_str() {
                            "psys" => out.psys_w = Some(watts),
                            "package-0" => out.package_w = Some(watts),
                            "core" => out.core_w = Some(watts),
                            "uncore" => out.uncore_w = Some(watts),
                            "dram" => out.dram_w = Some(watts),
                            _ => {}
                        }
                    }
                }
            }
            prev_rapl.insert(z.name.clone(), (curr_uj, now));
        }
    }

    // 2. Power supplies (AC, main battery, wireless peripherals)
    if let Ok(entries) = fs::read_dir("/sys/class/power_supply") {
        for entry in entries.flatten() {
            let dir = entry.path();
            let fname = entry.file_name().to_string_lossy().to_string();
            let ptype = fs::read_to_string(dir.join("type"))
                .map(|s| s.trim().to_string())
                .unwrap_or_default();

            if ptype == "Mains" {
                if let Some(online) = read_u32_file(&dir.join("online")) {
                    out.ac_online = Some(online == 1);
                }
            } else if fname.starts_with("BAT") && ptype == "Battery" {
                let capacity_pct = read_u32_file(&dir.join("capacity")).unwrap_or(0);
                let status = fs::read_to_string(dir.join("status"))
                    .map(|s| s.trim().to_string())
                    .unwrap_or_else(|_| "Unknown".to_string());
                let energy_now = read_u64_file(&dir.join("energy_now"));
                let energy_full = read_u64_file(&dir.join("energy_full"));
                let energy_design = read_u64_file(&dir.join("energy_full_design"));
                let power_now = read_u64_file(&dir.join("power_now"));
                let voltage_now = read_u64_file(&dir.join("voltage_now"));
                let model = fs::read_to_string(dir.join("model_name"))
                    .map(|s| s.trim().to_string())
                    .unwrap_or_else(|_| fname.clone());

                let health_pct = match (energy_full, energy_design) {
                    (Some(f), Some(d)) if d > 0 => Some(round1(((f as f32 / d as f32) * 100.0).min(100.0))),
                    _ => None,
                };
                out.battery = Some(BatteryMetrics {
                    capacity_pct,
                    status,
                    health_pct,
                    energy_wh: energy_now.map(|e| round1(e as f32 / 1_000_000.0)),
                    full_wh: energy_full.map(|e| round1(e as f32 / 1_000_000.0)),
                    power_w: power_now.map(|p| round1(p as f32 / 1_000_000.0)),
                    voltage_v: voltage_now.map(|v| round1(v as f32 / 1_000_000.0)),
                    model,
                });
            } else if ptype == "Battery" {
                let name = fs::read_to_string(dir.join("model_name"))
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| fname.clone());
                let capacity_pct = read_u32_file(&dir.join("capacity"));
                let status = fs::read_to_string(dir.join("status"))
                    .map(|s| s.trim().to_string())
                    .unwrap_or_else(|_| "Unknown".to_string());
                let online = read_u32_file(&dir.join("online")).unwrap_or(1) == 1;
                out.peripherals.push(PeripheralBattery {
                    name,
                    capacity_pct,
                    status,
                    online,
                });
            }
        }
    }

    // Choose best headline Watt readout
    if let Some(w) = out.psys_w {
        out.display_w = Some(w);
        out.display_source = "Intel RAPL (Platform)".to_string();
    } else if let Some(w) = out.package_w {
        out.display_w = Some(w);
        out.display_source = "Intel RAPL (CPU Pkg)".to_string();
    } else if let Some(ref b) = out.battery {
        out.display_w = b.power_w;
        out.display_source = if out.ac_online == Some(true) {
            "Battery Sensor (AC — enable RAPL helper for live CPU W)".to_string()
        } else {
            "Battery Discharge".to_string()
        };
    }

    out
}

fn read_disks() -> Vec<DiskMetrics> {
    let mut out = Vec::new();
    let mut seen_mounts = Vec::new();
    let Ok(mounts) = fs::read_to_string("/proc/mounts") else {
        return out;
    };

    for line in mounts.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 3 {
            continue;
        }
        let dev = parts[0];
        let mount = parts[1].replace("\\040", " ");
        let fs_type = parts[2];

        if !dev.starts_with("/dev/") {
            continue;
        }
        if matches!(
            fs_type,
            "squashfs" | "tmpfs" | "devtmpfs" | "overlay" | "fuse.portal"
        ) {
            continue;
        }
        // Keep root and external/media mounts, skip internal btrfs subvolumes duplicating `/`
        let keep = mount == "/"
            || mount.starts_with("/mnt/")
            || mount.starts_with("/run/media/")
            || mount.starts_with("/media/");
        if !keep || seen_mounts.contains(&mount) {
            continue;
        }
        seen_mounts.push(mount.clone());

        if let Ok(st) = statvfs(mount.as_str()) {
            let bsize = st.fragment_size() as u64;
            let total = st.blocks() as u64 * bsize;
            let avail = st.blocks_available() as u64 * bsize;
            let free = st.blocks_free() as u64 * bsize;
            let used = total.saturating_sub(free);
            if total == 0 {
                continue;
            }
            let gb = 1024.0 * 1024.0 * 1024.0_f64;
            let label = if mount == "/" {
                "Root NVMe".to_string()
            } else {
                Path::new(&mount)
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_else(|| mount.clone())
            };
            out.push(DiskMetrics {
                mount,
                label,
                fs_type: fs_type.to_string(),
                total_gb: round1((total as f64 / gb) as f32),
                used_gb: round1((used as f64 / gb) as f32),
                free_gb: round1((avail as f64 / gb) as f32),
                used_pct: round1(((used as f64 / total as f64) * 100.0) as f32),
            });
        }
    }
    out
}

fn sample_disk_io(prev: &mut Option<(u64, u64, Instant)>, now: Instant) -> DiskIoMetrics {
    let Ok(raw) = fs::read_to_string("/proc/diskstats") else {
        return DiskIoMetrics::default();
    };
    let mut read_sectors = 0u64;
    let mut write_sectors = 0u64;

    for line in raw.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 10 {
            continue;
        }
        let dev = cols[2];
        // Whole disks only (nvme0n1, sda, sdb...)
        let is_whole = (dev.starts_with("nvme") && !dev.contains('p'))
            || ((dev.starts_with("sd") || dev.starts_with("vd"))
                && dev.len() == 3
                && dev.chars().last().is_some_and(|c| c.is_ascii_alphabetic()));
        if !is_whole {
            continue;
        }
        read_sectors += cols[5].parse::<u64>().unwrap_or(0);
        write_sectors += cols[9].parse::<u64>().unwrap_or(0);
    }

    let mut out = DiskIoMetrics::default();
    if let Some((pr, pw, pt)) = *prev {
        let dt = now.saturating_duration_since(pt).as_secs_f64();
        if dt >= 0.2 {
            let dr = read_sectors.saturating_sub(pr) as f64 * 512.0;
            let dw = write_sectors.saturating_sub(pw) as f64 * 512.0;
            out.read_mbs = round1(((dr / (1024.0 * 1024.0)) / dt) as f32);
            out.write_mbs = round1(((dw / (1024.0 * 1024.0)) / dt) as f32);
        }
    }
    *prev = Some((read_sectors, write_sectors, now));
    out
}

fn sample_network(
    prev: &mut HashMap<String, (u64, u64, Instant)>,
    now: Instant,
) -> Vec<NetMetrics> {
    let mut out = Vec::new();
    let Ok(raw) = fs::read_to_string("/proc/net/dev") else {
        return out;
    };

    for line in raw.lines().skip(2) {
        let Some((iface_raw, rest)) = line.split_once(':') else {
            continue;
        };
        let iface = iface_raw.trim().to_string();
        if iface == "lo"
            || iface.starts_with("veth")
            || iface.starts_with("br-")
            || iface.starts_with("docker")
            || iface.starts_with("podman")
            || iface.starts_with("virbr")
        {
            continue;
        }
        let cols: Vec<u64> = rest
            .split_whitespace()
            .filter_map(|s| s.parse::<u64>().ok())
            .collect();
        if cols.len() < 9 {
            continue;
        }
        let rx_bytes = cols[0];
        let tx_bytes = cols[8];

        let oper = fs::read_to_string(format!("/sys/class/net/{iface}/operstate"))
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        let up = oper == "up";
        let kind = if Path::new(&format!("/sys/class/net/{iface}/wireless")).exists()
            || iface.starts_with("wl")
        {
            "wifi".to_string()
        } else {
            "ethernet".to_string()
        };

        let (rx_kbs, tx_kbs) = if let Some((prx, ptx, pt)) = prev.get(&iface).copied() {
            let dt = now.saturating_duration_since(pt).as_secs_f64();
            if dt >= 0.2 {
                let drx = rx_bytes.saturating_sub(prx) as f64 / 1024.0 / dt;
                let dtx = tx_bytes.saturating_sub(ptx) as f64 / 1024.0 / dt;
                (round1(drx as f32), round1(dtx as f32))
            } else {
                (0.0, 0.0)
            }
        } else {
            (0.0, 0.0)
        };
        prev.insert(iface.clone(), (rx_bytes, tx_bytes, now));

        let gb = 1024.0 * 1024.0 * 1024.0_f64;
        // Skip dead/unconnected dummy ethernet ports with 0 bytes
        if !up && rx_bytes == 0 && tx_bytes == 0 && kind == "ethernet" {
            continue;
        }
        out.push(NetMetrics {
            iface,
            kind,
            up,
            rx_kbs,
            tx_kbs,
            rx_total_gb: round1((rx_bytes as f64 / gb) as f32),
            tx_total_gb: round1((tx_bytes as f64 / gb) as f32),
        });
    }
    out.sort_by(|a, b| b.up.cmp(&a.up).then_with(|| a.iface.cmp(&b.iface)));
    out
}
