use std::collections::VecDeque;

use serde::{Deserialize, Serialize};

use crate::config::{resolve_protection_decision, AppConfig, GameEntry, ProcessActionPolicy};

const BASELINE_WINDOW_LEN: usize = 15;
const SPIKE_MULTIPLIER: f32 = 1.6;
const SPIKE_OFFSET_MS: f32 = 20.0;
const FALLBACK_GATEWAY_SPIKE_MS: f32 = 35.0;
const FALLBACK_HOP2_SPIKE_MS: f32 = 60.0;
const FALLBACK_BORDER_SPIKE_MS: f32 = 80.0;
const FALLBACK_ANCHOR_SPIKE_MS: f32 = 90.0;
const PROCESS_CONGESTION_THRESHOLD_BPS: u64 = 50 * 1024;
const EXTERNAL_SHIFT_CONFIRM_TICKS: u32 = 3;
const REMEDIATION_EVAL_MIN_MS: u64 = 5_000;
const WIFI_24GHZ_MAX_GHZ: f32 = 3.0;
const WIFI_WEAK_SIGNAL_PERCENT: u32 = 60;
const DNS_SLOW_THRESHOLD_MS: f32 = 150.0;

/// Physical or wireless link type of the active gaming network interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum LinkType {
    Ethernet,
    WiFi,
    #[default]
    Unknown,
}

/// Measured RTT and packet loss for an individual traceroute hop.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HopLatency {
    pub ttl: u8,
    pub ip_label: String,
    pub rtt_ms: Option<f32>,
    pub lost: bool,
}

/// Single synchronous probe sample across gateway, ISP hop 2, border hop, and regional anchor.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProbeSample {
    pub timestamp_ms: u64,
    pub gateway_rtt_ms: Option<f32>,
    pub isp_hop2_rtt_ms: Option<f32>,
    pub border_hop_rtt_ms: Option<f32>,
    pub anchor_rtt_ms: Option<f32>,
    pub gateway_lost: bool,
    pub anchor_lost: bool,
}

/// Per-process network throughput sampled during a diagnostic tick.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessBandwidth {
    pub pid: u32,
    pub name: String,
    pub tx_bytes_per_sec: u64,
    pub rx_bytes_per_sec: u64,
}

/// Snapshot of local adapter link, Wi-Fi radio, power-saving, DNS, and VPN/tunnel health.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AdapterAudit {
    pub interface_name: String,
    pub link_type: LinkType,
    pub wifi_band_ghz: Option<f32>,
    pub signal_percent: Option<u32>,
    pub link_speed_mbps: u64,
    pub power_saving_enabled: Option<bool>,
    pub dns_servers: Vec<String>,
    pub dns_probe_ms: Option<f32>,
    #[serde(default)]
    pub wifi_interface_guid: Option<String>,
    #[serde(default)]
    pub active_vpns: Vec<String>,
}

/// Gamer-facing 4-step diagnostic verdict for the current tick or evaluation window.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum DiagnosisVerdict {
    Healthy,
    LocalProcessCongestion { offenders: Vec<ProcessBandwidth> },
    LocalBufferbloatOrWifi { detail: String },
    AdapterConfigSuboptimal { findings: Vec<String> },
    ExternalIspRouteShift { border_hop_ms: f32, anchor_ms: f32 },
    UnknownRecurringIssue { signature: String },
}

/// Recommended remediation action derived from the diagnostic verdict.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RemediationKind {
    None,
    ThrottleAndPauseUpdates {
        suspend_pids: Vec<u32>,
        throttle_pids: Vec<u32>,
    },
    AdapterAndDnsAdvice,
    NotifyExternalIspShift,
    EscalateUnknownIssue {
        signature: String,
    },
}

/// Output of evaluating a single probe tick.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TickDecision {
    pub verdict: DiagnosisVerdict,
    pub remediation: RemediationKind,
    pub baseline_anchor_ms: Option<f32>,
    pub baseline_gateway_ms: Option<f32>,
    pub baseline_border_ms: Option<f32>,
    pub spike_detected: bool,
    pub hop2_ignored_as_rate_limit: bool,
}

/// Outcome of the 5–10 second post-remediation observation window.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RemediationOutcome {
    Observing,
    Recovered,
    PersistsNeedsEscalation,
}

/// Alias for `RemediationOutcome`.
pub type OutcomeDecision = RemediationOutcome;

/// Stateful 4-step diagnostic engine and post-remediation evaluation state machine.
#[derive(Debug, Clone)]
pub struct AnalyzerStateMachine {
    gateway_baseline: VecDeque<f32>,
    hop2_baseline: VecDeque<f32>,
    border_baseline: VecDeque<f32>,
    anchor_baseline: VecDeque<f32>,
    external_shift_streak: u32,
    remediation_active: bool,
    remediation_started_ms: Option<u64>,
    escalated_signature: Option<String>,
    last_verdict: DiagnosisVerdict,
}

impl Default for AnalyzerStateMachine {
    fn default() -> Self {
        Self::new()
    }
}

impl AnalyzerStateMachine {
    /// Creates a new diagnostic state machine with empty baseline windows.
    pub fn new() -> Self {
        Self {
            gateway_baseline: VecDeque::with_capacity(BASELINE_WINDOW_LEN),
            hop2_baseline: VecDeque::with_capacity(BASELINE_WINDOW_LEN),
            border_baseline: VecDeque::with_capacity(BASELINE_WINDOW_LEN),
            anchor_baseline: VecDeque::with_capacity(BASELINE_WINDOW_LEN),
            external_shift_streak: 0,
            remediation_active: false,
            remediation_started_ms: None,
            escalated_signature: None,
            last_verdict: DiagnosisVerdict::Healthy,
        }
    }

    /// Returns the most recent diagnostic verdict produced by the state machine.
    pub fn current_verdict(&self) -> &DiagnosisVerdict {
        &self.last_verdict
    }

    /// Returns whether a post-remediation observation window is currently active.
    pub fn remediation_active(&self) -> bool {
        self.remediation_active
    }

    /// Returns the timestamp (in milliseconds) at which the active remediation started, if any.
    pub fn remediation_started_ms(&self) -> Option<u64> {
        self.remediation_started_ms
    }

    /// Records the timestamp at which local remediation actions were applied
    /// if an observation window is not already active.
    pub fn notify_remediation_applied(&mut self, timestamp_ms: u64) {
        if !self.remediation_active {
            self.remediation_active = true;
            self.remediation_started_ms = Some(timestamp_ms);
        }
    }

    /// Runs the 4-step diagnostic pipeline on a single probe sample, process list, and adapter audit.
    pub fn evaluate_tick(
        &mut self,
        sample: &ProbeSample,
        traffic: &[ProcessBandwidth],
        audit: &AdapterAudit,
        cfg: &AppConfig,
        active_game: Option<&GameEntry>,
    ) -> TickDecision {
        let base_gateway = median_f32(&self.gateway_baseline);
        let base_hop2 = median_f32(&self.hop2_baseline);
        let base_border = median_f32(&self.border_baseline);
        let base_anchor = median_f32(&self.anchor_baseline);

        // Step 1: Spike detection and downstream-propagation verification.
        let gateway_spiked = is_spiked(
            sample.gateway_rtt_ms,
            sample.gateway_lost,
            base_gateway,
            FALLBACK_GATEWAY_SPIKE_MS,
        );
        let border_spiked = is_spiked(
            sample.border_hop_rtt_ms,
            false,
            base_border,
            FALLBACK_BORDER_SPIKE_MS,
        );
        let anchor_spiked = is_spiked(
            sample.anchor_rtt_ms,
            sample.anchor_lost,
            base_anchor,
            FALLBACK_ANCHOR_SPIKE_MS,
        );
        let hop2_anomalous = is_spiked(
            sample.isp_hop2_rtt_ms,
            false,
            base_hop2,
            FALLBACK_HOP2_SPIKE_MS,
        ) || (base_hop2.is_some() && sample.isp_hop2_rtt_ms.is_none());

        let downstream_degraded = border_spiked || anchor_spiked;
        let hop2_ignored_as_rate_limit =
            hop2_anomalous && !downstream_degraded && !gateway_spiked;
        let spike_detected = gateway_spiked || downstream_degraded;

        // Step 2: Adapter & Wi-Fi configuration audit.
        let adapter_findings = audit_adapter(audit);

        // Step 3: Healthy / non-spike classification and sliding baseline update.
        if !spike_detected {
            self.external_shift_streak = 0;
            self.escalated_signature = None;

            if !sample.gateway_lost {
                push_stable_sample(&mut self.gateway_baseline, sample.gateway_rtt_ms);
            }
            if !hop2_anomalous {
                push_stable_sample(&mut self.hop2_baseline, sample.isp_hop2_rtt_ms);
            }
            push_stable_sample(&mut self.border_baseline, sample.border_hop_rtt_ms);
            if !sample.anchor_lost {
                push_stable_sample(&mut self.anchor_baseline, sample.anchor_rtt_ms);
            }

            let (verdict, remediation) = if adapter_findings.is_empty() {
                (DiagnosisVerdict::Healthy, RemediationKind::None)
            } else {
                (
                    DiagnosisVerdict::AdapterConfigSuboptimal {
                        findings: adapter_findings,
                    },
                    RemediationKind::AdapterAndDnsAdvice,
                )
            };

            self.last_verdict = verdict.clone();
            return TickDecision {
                verdict,
                remediation,
                baseline_anchor_ms: median_f32(&self.anchor_baseline),
                baseline_gateway_ms: median_f32(&self.gateway_baseline),
                baseline_border_ms: median_f32(&self.border_baseline),
                spike_detected: false,
                hop2_ignored_as_rate_limit,
            };
        }

        // Step 4: Fault isolation (local process hog -> gateway/Wi-Fi -> external ISP route shift).
        let (offenders, suspend_pids, throttle_pids) =
            filter_offenders(traffic, cfg, active_game);

        let (verdict, remediation) = if !offenders.is_empty() {
            self.external_shift_streak = 0;
            self.escalated_signature = None;
            self.notify_remediation_applied(sample.timestamp_ms);
            (
                DiagnosisVerdict::LocalProcessCongestion { offenders },
                RemediationKind::ThrottleAndPauseUpdates {
                    suspend_pids,
                    throttle_pids,
                },
            )
        } else if let Some(sig) = self.escalated_signature.clone() {
            (
                DiagnosisVerdict::UnknownRecurringIssue {
                    signature: sig.clone(),
                },
                RemediationKind::EscalateUnknownIssue { signature: sig },
            )
        } else if gateway_spiked {
            self.external_shift_streak = 0;
            self.notify_remediation_applied(sample.timestamp_ms);
            (
                DiagnosisVerdict::LocalBufferbloatOrWifi {
                    detail: format_local_bufferbloat_detail(sample, audit),
                },
                RemediationKind::AdapterAndDnsAdvice,
            )
        } else {
            self.external_shift_streak = self.external_shift_streak.saturating_add(1);
            if self.external_shift_streak >= EXTERNAL_SHIFT_CONFIRM_TICKS
                && (border_spiked || anchor_spiked)
            {
                (
                    DiagnosisVerdict::ExternalIspRouteShift {
                        border_hop_ms: sample.border_hop_rtt_ms.unwrap_or(-1.0),
                        anchor_ms: sample.anchor_rtt_ms.unwrap_or(-1.0),
                    },
                    RemediationKind::NotifyExternalIspShift,
                )
            } else if !adapter_findings.is_empty() {
                (
                    DiagnosisVerdict::AdapterConfigSuboptimal {
                        findings: adapter_findings,
                    },
                    RemediationKind::AdapterAndDnsAdvice,
                )
            } else {
                // Transient downstream anomaly (< 3 stable ticks): observe without local mutation.
                (DiagnosisVerdict::Healthy, RemediationKind::None)
            }
        };

        self.last_verdict = verdict.clone();
        TickDecision {
            verdict,
            remediation,
            baseline_anchor_ms: base_anchor,
            baseline_gateway_ms: base_gateway,
            baseline_border_ms: base_border,
            spike_detected: true,
            hop2_ignored_as_rate_limit,
        }
    }

    /// Evaluates post-remediation probe samples over a 5–10s window to confirm recovery
    /// or escalate an unresolved recurring issue.
    pub fn evaluate_remediation_outcome(
        &mut self,
        post_samples: &[ProbeSample],
    ) -> RemediationOutcome {
        if post_samples.is_empty() {
            if self.remediation_active {
                return RemediationOutcome::Observing;
            }
            self.remediation_active = false;
            self.remediation_started_ms = None;
            self.last_verdict = DiagnosisVerdict::Healthy;
            return RemediationOutcome::Recovered;
        }

        let base_anchor = median_f32(&self.anchor_baseline).unwrap_or(25.0);
        let base_gateway = median_f32(&self.gateway_baseline).unwrap_or(5.0);

        let first_ts = post_samples.first().map(|s| s.timestamp_ms).unwrap_or(0);
        let last_ts = post_samples.last().map(|s| s.timestamp_ms).unwrap_or(0);
        let post_span_ms = last_ts.saturating_sub(first_ts);
        let since_remediation_ms = self
            .remediation_started_ms
            .map(|start| last_ts.saturating_sub(start))
            .unwrap_or(post_span_ms);

        let window_elapsed = since_remediation_ms >= REMEDIATION_EVAL_MIN_MS
            || post_span_ms >= REMEDIATION_EVAL_MIN_MS;

        if !window_elapsed {
            return RemediationOutcome::Observing;
        }

        let persistent_spike_count = post_samples
            .iter()
            .filter(|s| {
                s.anchor_lost
                    || s.anchor_rtt_ms
                        .is_some_and(|rtt| rtt.is_finite() && rtt > base_anchor * 2.0)
            })
            .count();

        let majority_elevated = persistent_spike_count * 2 >= post_samples.len();

        if majority_elevated {
            let gw_elevated = post_samples
                .iter()
                .filter(|s| {
                    s.gateway_lost
                        || s.gateway_rtt_ms
                            .is_some_and(|rtt| rtt.is_finite() && rtt > base_gateway * 2.0)
                })
                .count()
                * 2
                >= post_samples.len();

            let signature = if gw_elevated {
                "persistent_gateway_and_anchor_spike_post_remediation".to_string()
            } else {
                "persistent_anchor_spike_gt2x_no_local_hog".to_string()
            };

            self.remediation_active = false;
            self.remediation_started_ms = None;
            self.escalated_signature = Some(signature.clone());
            self.last_verdict = DiagnosisVerdict::UnknownRecurringIssue { signature };
            RemediationOutcome::PersistsNeedsEscalation
        } else {
            self.remediation_active = false;
            self.remediation_started_ms = None;
            self.escalated_signature = None;
            self.last_verdict = DiagnosisVerdict::Healthy;
            RemediationOutcome::Recovered
        }
    }
}

fn push_stable_sample(buf: &mut VecDeque<f32>, value: Option<f32>) {
    let Some(v) = value else {
        return;
    };
    if !v.is_finite() || v < 0.0 {
        return;
    }
    if buf.len() >= BASELINE_WINDOW_LEN {
        buf.pop_front();
    }
    buf.push_back(v);
}

fn median_f32(buf: &VecDeque<f32>) -> Option<f32> {
    if buf.is_empty() {
        return None;
    }
    let mut sorted: Vec<f32> = buf.iter().copied().filter(|v| v.is_finite()).collect();
    if sorted.is_empty() {
        return None;
    }
    sorted.sort_by(f32::total_cmp);
    let mid = sorted.len() / 2;
    if sorted.len() % 2 == 1 {
        Some(sorted[mid])
    } else {
        Some((sorted[mid - 1] + sorted[mid]) / 2.0)
    }
}

fn is_spiked(rtt: Option<f32>, lost: bool, baseline: Option<f32>, fallback_ms: f32) -> bool {
    if lost {
        return true;
    }
    let Some(val) = rtt else {
        return false;
    };
    if !val.is_finite() {
        return false;
    }
    match baseline {
        Some(base) => val > base * SPIKE_MULTIPLIER + SPIKE_OFFSET_MS,
        None => val > fallback_ms,
    }
}

fn filter_offenders(
    traffic: &[ProcessBandwidth],
    cfg: &AppConfig,
    active_game: Option<&GameEntry>,
) -> (Vec<ProcessBandwidth>, Vec<u32>, Vec<u32>) {
    let mut offenders = Vec::new();
    let mut suspend_pids = Vec::new();
    let mut throttle_pids = Vec::new();

    for proc_bw in traffic {
        let policy = resolve_protection_decision(&proc_bw.name, active_game, cfg);
        if policy == ProcessActionPolicy::StrictProtected {
            continue;
        }
        let total_bps = proc_bw
            .tx_bytes_per_sec
            .saturating_add(proc_bw.rx_bytes_per_sec);
        if total_bps >= PROCESS_CONGESTION_THRESHOLD_BPS {
            offenders.push(proc_bw.clone());
            match policy {
                ProcessActionPolicy::OptInSuspendAllowed => suspend_pids.push(proc_bw.pid),
                ProcessActionPolicy::ThrottleUploadAndPriority => throttle_pids.push(proc_bw.pid),
                ProcessActionPolicy::StrictProtected => {}
            }
        }
    }

    offenders.sort_by(|a, b| {
        let total_a = a.tx_bytes_per_sec.saturating_add(a.rx_bytes_per_sec);
        let total_b = b.tx_bytes_per_sec.saturating_add(b.rx_bytes_per_sec);
        total_b
            .cmp(&total_a)
            .then_with(|| a.name.cmp(&b.name))
            .then_with(|| a.pid.cmp(&b.pid))
    });

    (offenders, suspend_pids, throttle_pids)
}

fn audit_adapter(audit: &AdapterAudit) -> Vec<String> {
    let mut findings = Vec::new();

    if audit.power_saving_enabled == Some(true) {
        findings.push(format!(
            "Mode hemat daya (Power Saving / EEE) pada adapter '{}' aktif dan dapat memicu lonjakan ping berkala.",
            audit.interface_name
        ));
    }

    if audit.link_type == LinkType::WiFi {
        if let Some(ghz) = audit.wifi_band_ghz {
            if ghz > 0.0 && ghz < WIFI_24GHZ_MAX_GHZ {
                findings.push(format!(
                    "Adapter '{}' memakai Wi-Fi {:.1} GHz yang rentan interferensi; disarankan pindah ke 5 GHz atau kabel LAN.",
                    audit.interface_name, ghz
                ));
            }
        }
        if let Some(sig) = audit.signal_percent {
            if sig < WIFI_WEAK_SIGNAL_PERCENT {
                findings.push(format!(
                    "Sinyal Wi-Fi pada '{}' lemah ({}% < {}%); dekatkan perangkat ke router atau gunakan kabel LAN.",
                    audit.interface_name, sig, WIFI_WEAK_SIGNAL_PERCENT
                ));
            }
        }
    }

    if let Some(dns_ms) = audit.dns_probe_ms {
        if dns_ms.is_finite() && dns_ms > DNS_SLOW_THRESHOLD_MS {
            findings.push(format!(
                "Respon DNS lambat ({dns_ms:.0} ms); pertimbangkan mengganti ke DNS yang lebih responsif seperti 1.1.1.1 atau 8.8.8.8."
            ));
        }
    }

    for vpn in &audit.active_vpns {
        findings.push(format!(
            "VPN/tunnel aktif terdeteksi: {vpn}. Nonaktifkan bila tidak dipakai saat bermain untuk menghindari rute/keepalive tambahan."
        ));
    }

    findings
}

fn format_local_bufferbloat_detail(sample: &ProbeSample, audit: &AdapterAudit) -> String {
    if sample.gateway_lost {
        return "Koneksi ke router/gateway rumah mengalami packet loss tanpa beban besar dari PC ini. Periksa kabel LAN, kekuatan sinyal Wi-Fi, atau restart router.".to_string();
    }

    let gw = sample.gateway_rtt_ms.unwrap_or(0.0);
    let anchor = sample.anchor_rtt_ms.unwrap_or(0.0);

    if audit.link_type == LinkType::WiFi {
        let signal_note = audit
            .signal_percent
            .map(|s| format!(", sinyal Wi-Fi {s}%"))
            .unwrap_or_default();
        return format!(
            "Lonjakan latensi terjadi di router/Wi-Fi rumah (gateway {gw:.1} ms, anchor {anchor:.1} ms{signal_note}) tanpa aplikasi berat di PC ini. Gunakan kabel LAN atau pindah ke Wi-Fi 5 GHz."
        );
    }

    format!(
        "Terjadi bufferbloat atau antrean padat di router rumah (gateway {gw:.1} ms, anchor {anchor:.1} ms) tanpa beban bandwidth besar dari PC ini. Periksa perangkat lain di jaringan atau aktifkan SQM/QoS router."
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn healthy_ethernet_audit() -> AdapterAudit {
        AdapterAudit {
            interface_name: "Ethernet".to_string(),
            link_type: LinkType::Ethernet,
            wifi_band_ghz: None,
            signal_percent: None,
            link_speed_mbps: 1000,
            power_saving_enabled: Some(false),
            dns_servers: vec!["1.1.1.1".to_string()],
            dns_probe_ms: Some(12.0),
            wifi_interface_guid: None,
            active_vpns: Vec::new(),
        }
    }

    fn make_sample(
        timestamp_ms: u64,
        gateway: f32,
        isp_hop2: f32,
        border_hop: f32,
        anchor: f32,
    ) -> ProbeSample {
        ProbeSample {
            timestamp_ms,
            gateway_rtt_ms: Some(gateway),
            isp_hop2_rtt_ms: Some(isp_hop2),
            border_hop_rtt_ms: Some(border_hop),
            anchor_rtt_ms: Some(anchor),
            gateway_lost: false,
            anchor_lost: false,
        }
    }

    #[test]
    fn test_hop2_spike_without_downstream_propagation_is_ignored() {
        let mut sm = AnalyzerStateMachine::new();
        let cfg = AppConfig::default();
        let audit = healthy_ethernet_audit();

        for i in 0..3 {
            let d = sm.evaluate_tick(
                &make_sample(i * 1000, 1.5, 8.0, 21.5, 22.0),
                &[],
                &audit,
                &cfg,
                None,
            );
            assert_eq!(d.verdict, DiagnosisVerdict::Healthy);
        }

        let spiked_hop2 = make_sample(3000, 1.5, 180.0, 21.5, 22.4);
        let decision = sm.evaluate_tick(&spiked_hop2, &[], &audit, &cfg, None);
        assert_eq!(decision.verdict, DiagnosisVerdict::Healthy);
        assert!(decision.hop2_ignored_as_rate_limit);
        assert!(!decision.spike_detected);
    }

    #[test]
    fn test_external_isp_route_shift_detected_when_downstream_jumps_and_pc_quiet() {
        let mut sm = AnalyzerStateMachine::new();
        let cfg = AppConfig::default();
        let audit = healthy_ethernet_audit();
        let quiet_pc = vec![ProcessBandwidth {
            pid: 1001,
            name: "svchost.exe".to_string(),
            tx_bytes_per_sec: 4_000,
            rx_bytes_per_sec: 8_000,
        }];

        for i in 0..3 {
            let d = sm.evaluate_tick(
                &make_sample(i * 1000, 1.8, 9.0, 22.0, 24.0),
                &quiet_pc,
                &audit,
                &cfg,
                None,
            );
            assert_eq!(d.verdict, DiagnosisVerdict::Healthy);
        }

        for i in 3..6 {
            let d = sm.evaluate_tick(
                &make_sample(i * 1000, 1.8, 12.0, 112.0, 115.0),
                &quiet_pc,
                &audit,
                &cfg,
                None,
            );
            if i == 5 {
                assert_eq!(
                    d.verdict,
                    DiagnosisVerdict::ExternalIspRouteShift {
                        border_hop_ms: 112.0,
                        anchor_ms: 115.0,
                    }
                );
                assert_eq!(d.remediation, RemediationKind::NotifyExternalIspShift);
            }
        }
    }

    #[test]
    fn test_local_process_congestion_identifies_offender_and_respects_safelist() {
        let mut sm = AnalyzerStateMachine::new();
        let cfg = AppConfig::default();
        let audit = healthy_ethernet_audit();
        let valorant = cfg.games.iter().find(|g| g.id == "valorant");

        for i in 0..3 {
            sm.evaluate_tick(
                &make_sample(i * 1000, 2.0, 8.0, 20.0, 22.0),
                &[],
                &audit,
                &cfg,
                valorant,
            );
        }

        let traffic = vec![
            ProcessBandwidth {
                pid: 2201,
                name: "Discord.exe".to_string(),
                tx_bytes_per_sec: 80 * 1024,
                rx_bytes_per_sec: 12 * 1024,
            },
            ProcessBandwidth {
                pid: 2202,
                name: "OneDrive.exe".to_string(),
                tx_bytes_per_sec: 1_800 * 1024,
                rx_bytes_per_sec: 20 * 1024,
            },
        ];

        let decision = sm.evaluate_tick(
            &make_sample(3000, 48.0, 52.0, 70.0, 145.0),
            &traffic,
            &audit,
            &cfg,
            valorant,
        );

        match decision.verdict {
            DiagnosisVerdict::LocalProcessCongestion { offenders } => {
                assert!(offenders.iter().any(|p| p.name == "OneDrive.exe"));
                assert!(!offenders.iter().any(|p| p.name == "Discord.exe"));
            }
            other => panic!("expected LocalProcessCongestion, got {other:?}"),
        }
        assert_eq!(
            decision.remediation,
            RemediationKind::ThrottleAndPauseUpdates {
                suspend_pids: vec![2202],
                throttle_pids: vec![],
            }
        );
    }

    #[test]
    fn test_local_bufferbloat_flagged_when_gateway_jumps_with_quiet_pc() {
        let mut sm = AnalyzerStateMachine::new();
        let cfg = AppConfig::default();
        let audit = healthy_ethernet_audit();

        for i in 0..3 {
            sm.evaluate_tick(
                &make_sample(i * 1000, 2.0, 8.0, 20.0, 22.0),
                &[],
                &audit,
                &cfg,
                None,
            );
        }

        let quiet_pc = vec![ProcessBandwidth {
            pid: 3301,
            name: "chrome.exe".to_string(),
            tx_bytes_per_sec: 5 * 1024,
            rx_bytes_per_sec: 9 * 1024,
        }];

        let decision = sm.evaluate_tick(
            &make_sample(3000, 95.0, 102.0, 118.0, 130.0),
            &quiet_pc,
            &audit,
            &cfg,
            None,
        );

        match decision.verdict {
            DiagnosisVerdict::LocalBufferbloatOrWifi { detail } => {
                assert!(detail.contains("router") || detail.contains("bufferbloat"));
            }
            other => panic!("expected LocalBufferbloatOrWifi, got {other:?}"),
        }
    }

    #[test]
    fn test_remediation_eval_triggers_unknown_recurring_issue_when_spike_persists() {
        let mut sm = AnalyzerStateMachine::new();
        let cfg = AppConfig::default();
        let audit = healthy_ethernet_audit();

        for i in 0..3 {
            sm.evaluate_tick(
                &make_sample(i * 1000, 2.0, 8.0, 20.0, 22.0),
                &[],
                &audit,
                &cfg,
                None,
            );
        }

        let hog = vec![ProcessBandwidth {
            pid: 4401,
            name: "OneDrive.exe".to_string(),
            tx_bytes_per_sec: 2 * 1024 * 1024,
            rx_bytes_per_sec: 0,
        }];
        let first_spike = sm.evaluate_tick(
            &make_sample(3000, 40.0, 50.0, 75.0, 120.0),
            &hog,
            &audit,
            &cfg,
            None,
        );
        assert!(matches!(
            first_spike.verdict,
            DiagnosisVerdict::LocalProcessCongestion { .. }
        ));
        sm.notify_remediation_applied(3500);

        let post_samples: Vec<ProbeSample> = (0..6)
            .map(|idx| make_sample(4500 + idx * 1000, 3.0, 10.0, 25.0, 68.0))
            .collect();

        let outcome = sm.evaluate_remediation_outcome(&post_samples);
        assert_eq!(outcome, RemediationOutcome::PersistsNeedsEscalation);
        assert!(matches!(
            sm.current_verdict(),
            DiagnosisVerdict::UnknownRecurringIssue { .. }
        ));
    }

    #[test]
    fn test_adapter_audit_flags_power_saving_and_weak_24ghz_wifi() {
        let mut sm = AnalyzerStateMachine::new();
        let cfg = AppConfig::default();
        let audit = AdapterAudit {
            interface_name: "Wi-Fi".to_string(),
            link_type: LinkType::WiFi,
            wifi_band_ghz: Some(2.4),
            signal_percent: Some(48),
            link_speed_mbps: 72,
            power_saving_enabled: Some(true),
            dns_servers: vec!["192.168.1.1".to_string()],
            dns_probe_ms: Some(18.0),
            wifi_interface_guid: None,
            active_vpns: Vec::new(),
        };

        let decision = sm.evaluate_tick(
            &make_sample(0, 3.0, 9.0, 20.0, 23.0),
            &[],
            &audit,
            &cfg,
            None,
        );

        match decision.verdict {
            DiagnosisVerdict::AdapterConfigSuboptimal { findings } => {
                assert_eq!(findings.len(), 3);
            }
            other => panic!("expected AdapterConfigSuboptimal, got {other:?}"),
        }
        assert_eq!(decision.remediation, RemediationKind::AdapterAndDnsAdvice);
    }

    #[test]
    fn test_remediation_eval_recovers_and_never_flags_active_launcher() {
        let mut sm = AnalyzerStateMachine::new();
        let mut cfg = AppConfig::default();
        cfg.auto_suspend_opt_in.push("steam.exe".to_string());
        let cs2 = cfg.games.iter().find(|g| g.id == "cs2");
        let audit = healthy_ethernet_audit();

        for i in 0..3 {
            sm.evaluate_tick(
                &make_sample(i * 1000, 2.0, 8.0, 20.0, 24.0),
                &[],
                &audit,
                &cfg,
                cs2,
            );
        }

        // Steam is the active launcher for CS2, so it must never be flagged as an offender.
        let traffic = vec![ProcessBandwidth {
            pid: 5501,
            name: "steam.exe".to_string(),
            tx_bytes_per_sec: 1_500 * 1024,
            rx_bytes_per_sec: 0,
        }];
        let decision = sm.evaluate_tick(
            &make_sample(3000, 65.0, 70.0, 90.0, 120.0),
            &traffic,
            &audit,
            &cfg,
            cs2,
        );
        assert!(matches!(
            decision.verdict,
            DiagnosisVerdict::LocalBufferbloatOrWifi { .. }
        ));

        let recovered_samples: Vec<ProbeSample> = (0..6)
            .map(|idx| make_sample(4000 + idx * 1000, 2.1, 8.2, 20.5, 24.5))
            .collect();
        let outcome = sm.evaluate_remediation_outcome(&recovered_samples);
        assert_eq!(outcome, RemediationOutcome::Recovered);
        assert!(!sm.remediation_active());
        assert_eq!(sm.remediation_started_ms(), None);
        assert_eq!(sm.current_verdict(), &DiagnosisVerdict::Healthy);
    }

    #[test]
    fn test_sub_5s_spiked_window_returns_observing_without_clearing_state() {
        let mut sm = AnalyzerStateMachine::new();
        let cfg = AppConfig::default();
        let audit = healthy_ethernet_audit();

        for i in 0..3 {
            sm.evaluate_tick(
                &make_sample(i * 1000, 2.0, 8.0, 20.0, 22.0),
                &[],
                &audit,
                &cfg,
                None,
            );
        }

        let hog = vec![ProcessBandwidth {
            pid: 6101,
            name: "OneDrive.exe".to_string(),
            tx_bytes_per_sec: 2 * 1024 * 1024,
            rx_bytes_per_sec: 0,
        }];
        let first_spike = sm.evaluate_tick(
            &make_sample(3000, 45.0, 50.0, 75.0, 120.0),
            &hog,
            &audit,
            &cfg,
            None,
        );
        assert!(matches!(
            first_spike.verdict,
            DiagnosisVerdict::LocalProcessCongestion { .. }
        ));
        assert!(sm.remediation_active());
        assert_eq!(sm.remediation_started_ms(), Some(3000));

        // Empty post_samples while observing must stay Observing and keep active state.
        assert_eq!(
            sm.evaluate_remediation_outcome(&[]),
            RemediationOutcome::Observing
        );
        assert!(sm.remediation_active());
        assert_eq!(sm.remediation_started_ms(), Some(3000));
        assert!(matches!(
            sm.current_verdict(),
            DiagnosisVerdict::LocalProcessCongestion { .. }
        ));

        // Sub-5s spiked window (< 5 samples) must return Observing, NOT Recovered/Healthy.
        let short_spiked = vec![
            make_sample(3500, 3.0, 10.0, 25.0, 80.0),
            make_sample(4500, 3.0, 10.0, 25.0, 82.0),
        ];
        assert_eq!(
            sm.evaluate_remediation_outcome(&short_spiked),
            RemediationOutcome::Observing
        );
        assert!(sm.remediation_active());
        assert_eq!(sm.remediation_started_ms(), Some(3000));
        assert!(matches!(
            sm.current_verdict(),
            DiagnosisVerdict::LocalProcessCongestion { .. }
        ));

        // Dense 5-sample burst within 1s must NOT bypass the 5s window via sample count.
        let dense_burst: Vec<ProbeSample> = (0..5)
            .map(|idx| make_sample(3200 + idx * 200, 3.0, 10.0, 25.0, 85.0))
            .collect();
        assert_eq!(
            sm.evaluate_remediation_outcome(&dense_burst),
            RemediationOutcome::Observing
        );
        assert!(sm.remediation_active());
        assert_eq!(sm.remediation_started_ms(), Some(3000));

        // Once >= 5000 ms have elapsed with persistent spike, it escalates and clears timer.
        let matured_spike = vec![make_sample(8000, 3.0, 10.0, 25.0, 85.0)];
        assert_eq!(
            sm.evaluate_remediation_outcome(&matured_spike),
            RemediationOutcome::PersistsNeedsEscalation
        );
        assert!(!sm.remediation_active());
        assert_eq!(sm.remediation_started_ms(), None);
        assert!(matches!(
            sm.current_verdict(),
            DiagnosisVerdict::UnknownRecurringIssue { .. }
        ));
    }

    #[test]
    fn test_consecutive_spike_ticks_preserve_original_remediation_started_ms() {
        let mut sm = AnalyzerStateMachine::new();
        let cfg = AppConfig::default();
        let audit = healthy_ethernet_audit();

        for i in 0..3 {
            sm.evaluate_tick(
                &make_sample(i * 1000, 2.0, 8.0, 20.0, 22.0),
                &[],
                &audit,
                &cfg,
                None,
            );
        }

        let quiet_pc = vec![ProcessBandwidth {
            pid: 7101,
            name: "chrome.exe".to_string(),
            tx_bytes_per_sec: 4 * 1024,
            rx_bytes_per_sec: 8 * 1024,
        }];

        // Initial spike at t=3000 starts the remediation observation timer.
        let d1 = sm.evaluate_tick(
            &make_sample(3000, 85.0, 90.0, 105.0, 118.0),
            &quiet_pc,
            &audit,
            &cfg,
            None,
        );
        assert!(matches!(
            d1.verdict,
            DiagnosisVerdict::LocalBufferbloatOrWifi { .. }
        ));
        assert_eq!(sm.remediation_started_ms(), Some(3000));

        // Subsequent consecutive spike ticks at t=4000, 5000, 6000 must NOT overwrite t=3000.
        for ts in [4000, 5000, 6000] {
            let d = sm.evaluate_tick(
                &make_sample(ts, 88.0, 92.0, 108.0, 122.0),
                &quiet_pc,
                &audit,
                &cfg,
                None,
            );
            assert!(matches!(
                d.verdict,
                DiagnosisVerdict::LocalBufferbloatOrWifi { .. }
            ));
            assert_eq!(sm.remediation_started_ms(), Some(3000));
        }

        // At t=7000 (4s since t=3000), still observing.
        assert_eq!(
            sm.evaluate_remediation_outcome(&[make_sample(7000, 3.0, 10.0, 25.0, 75.0)]),
            RemediationOutcome::Observing
        );
        assert_eq!(sm.remediation_started_ms(), Some(3000));

        // At t=8000 (5s since original t=3000), escalates cleanly.
        assert_eq!(
            sm.evaluate_remediation_outcome(&[make_sample(8000, 3.0, 10.0, 25.0, 75.0)]),
            RemediationOutcome::PersistsNeedsEscalation
        );
        assert!(!sm.remediation_active());
        assert_eq!(sm.remediation_started_ms(), None);

        // Consecutive LocalProcessCongestion ticks also preserve their first start timestamp.
        let hog = vec![ProcessBandwidth {
            pid: 7102,
            name: "OneDrive.exe".to_string(),
            tx_bytes_per_sec: 2 * 1024 * 1024,
            rx_bytes_per_sec: 0,
        }];
        for ts in [9000, 10000, 11000] {
            let d = sm.evaluate_tick(
                &make_sample(ts, 48.0, 52.0, 75.0, 125.0),
                &hog,
                &audit,
                &cfg,
                None,
            );
            assert!(matches!(
                d.verdict,
                DiagnosisVerdict::LocalProcessCongestion { .. }
            ));
            assert_eq!(sm.remediation_started_ms(), Some(9000));
        }
    }
}
