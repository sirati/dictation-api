//! Transport-independent DDP 0.1 (`major = 0`, `minor = 1`) Broker protocol core.

use dictation_protocol::{
    constants::{
        CORE_FEATURES, DEFAULT_SECURITY_LEVELS, DELIVERY_TIMEOUT, END_INTENT_TIMEOUT,
        FEATURE_CONTEXT, FEATURE_END_INTENT, FEATURE_LIVE_TRANSCRIPT, FEATURE_LIVE_TRANSCRIPT_EDIT,
        FEATURE_VISUALIZATION, FOCUS_QUERY_WINDOW, HELLO_TIMEOUT, OFFER_TIMEOUT,
        PROCESSING_FEATURES, PROTOCOL_MAJOR, PROTOCOL_MINOR, PROVIDER_TIMEOUT, STALL_TIMEOUT,
        START_TIMEOUT, disconnected_codes, end_reject_codes, ended_codes, error_codes,
        security_levels, start_reasons, status_codes, status_states,
    },
    consumer::{ActiveStatusReply, ConsumerEvent, ConsumerRequest, EndReply, SessionSnapshot},
    provider::{BeginReply, ProviderEvent, ProviderRequest, ProviderRole},
    types::{
        ApiError, ApplicationInfo, DictationContext, DisconnectedEvent, EmptyOk, HelloReply,
        LiveTranscript, LiveTranscriptEdit, Role, SessionPhase, SessionStatus, Transcript,
        VisualizationFrame,
    },
    validation::{intersect_features, validate_security_level_list},
    wire::{CommandParseError, HelloMajorCheck, RawCommand},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::{HashMap, HashSet, VecDeque},
    path::Path,
    time::{Duration, Instant},
};

/// Opaque per-connection identifier assigned by the transport layer.
pub type ConnId = String;

/// Default maximum concurrent non-terminal sessions across the Broker (RFC §8.3: `>= 8`).
pub const DEFAULT_MAX_SESSIONS: usize = 16;

/// Default maximum concurrent authenticated connections per role.
pub const DEFAULT_MAX_CONNS: usize = 256;

/// Minimum interval between outbound `visualization` events per session (`<= 30 Hz`, RFC §5.4.1).
const MIN_VIS_INTERVAL: Duration = Duration::from_nanos(33_333_334);

/// Equivalence class of OS processes sharing one focus identity and anti-probing budget (RFC §3.4).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum AppInstanceId {
    Pid(u32),
    Group(String),
}

/// Kernel-verified peer process identity attached at IPC accept / D-Bus bridge time (RFC §3.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerIdentity {
    pub pid: u32,
    pub start_time: Option<u64>,
    pub app_instance: AppInstanceId,
    pub executable_path: Option<String>,
}

impl PeerIdentity {
    pub fn from_pid(pid: u32) -> Self {
        Self {
            pid,
            start_time: None,
            app_instance: AppInstanceId::Pid(pid),
            executable_path: None,
        }
    }
}

fn executable_basename(path: &str) -> Option<&str> {
    path.rsplit(['/', '\\']).next().filter(|s| !s.is_empty())
}

/// Broker policy rule classifying a Provider's security level (RFC §5.5).
///
/// A rule matches when every specified (`Some`) field matches exactly (`executable_name` compares
/// against the basename of the peer's kernel-verified `executable_path`). First matching rule wins.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderSecurityRule {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<ProviderRole>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub executable_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub executable_path: Option<String>,
    pub security: String,
}

/// Broker policy rule imposing a minimum Provider security level on a focused application (RFC §5.5).
///
/// A rule matches when every specified (`Some`) field matches exactly (`executable_name` compares
/// against the basename of the verified `executable_path`). All matching rules combine via max rank.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppSecurityRule {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub executable_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub executable_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    pub min_security: String,
}

/// Local Broker policy knobs and security policy configuration (RFC §1.2, §5.5, §9).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct BrokerPolicy {
    /// Denied operations: `(optional role filter, op name, optional pid filter)`.
    pub denied_ops: Vec<(Option<Role>, String, Option<u32>)>,
    /// Optional features withheld from `HelloReply.features`.
    pub denied_features: HashSet<String>,
    /// Omit `target` metadata from Provider `start_session` and `target_updated` events.
    pub omit_target: bool,
    /// Directly reply `{ "accepted": false, "code": "policy" }` to Consumer `end`.
    pub policy_reject_end: bool,
    /// Cap on concurrent non-terminal sessions across the Broker.
    pub max_sessions: usize,
    /// Cap on concurrent authenticated connections per role (`Consumer` or `Provider`).
    pub max_conns: usize,
    /// Broker-ordered Provider security levels from least secure (`[0]`) to most secure (RFC §5.5).
    pub security_levels: Vec<String>,
    /// Fallback Provider security level for unclassified Providers (defaults to `security_levels[0]`).
    pub default_provider_security: Option<String>,
    /// Ordered Provider classification rules (first match wins).
    pub provider_security: Vec<ProviderSecurityRule>,
    /// Application minimum security rules (all matches combine via max rank).
    pub app_security: Vec<AppSecurityRule>,
}

impl Default for BrokerPolicy {
    fn default() -> Self {
        Self {
            denied_ops: Vec::new(),
            denied_features: HashSet::new(),
            omit_target: false,
            policy_reject_end: false,
            max_sessions: DEFAULT_MAX_SESSIONS,
            max_conns: DEFAULT_MAX_CONNS,
            security_levels: DEFAULT_SECURITY_LEVELS
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            default_provider_security: None,
            provider_security: Vec::new(),
            app_security: Vec::new(),
        }
    }
}

impl BrokerPolicy {
    /// Load and strictly validate a JSON policy configuration file (fail closed on error).
    pub fn from_json_file(path: &Path) -> Result<Self, Box<dyn std::error::Error>> {
        let contents = std::fs::read_to_string(path)?;
        let policy: Self = serde_json::from_str(&contents)?;
        policy.validate()?;
        Ok(policy)
    }

    /// Validate `security_levels`, `default_provider_security`, and all rule levels.
    pub fn validate(&self) -> Result<(), String> {
        validate_security_level_list(&self.security_levels, "security_levels")
            .map_err(|e| e.to_string())?;
        if let Some(ref default_lvl) = self.default_provider_security {
            if self.security_rank(default_lvl).is_none() {
                return Err(format!(
                    "default_provider_security '{default_lvl}' is not present in security_levels"
                ));
            }
        }
        for (idx, rule) in self.provider_security.iter().enumerate() {
            if self.security_rank(&rule.security).is_none() {
                return Err(format!(
                    "provider_security[{idx}].security '{}' is not present in security_levels",
                    rule.security
                ));
            }
        }
        for (idx, rule) in self.app_security.iter().enumerate() {
            if self.security_rank(&rule.min_security).is_none() {
                return Err(format!(
                    "app_security[{idx}].min_security '{}' is not present in security_levels",
                    rule.min_security
                ));
            }
        }
        Ok(())
    }

    /// Return the 0-based rank of `level` in `security_levels`, or `None` if unknown.
    pub fn security_rank(&self, level: &str) -> Option<usize> {
        self.security_levels.iter().position(|l| l == level)
    }

    /// Return true iff `actual` has rank >= `required` in `security_levels`.
    pub fn satisfies_security(&self, actual: &str, required: &str) -> bool {
        matches!(
            (self.security_rank(actual), self.security_rank(required)),
            (Some(a), Some(r)) if a >= r
        )
    }

    /// Return the higher-ranked of two optional security levels.
    pub fn max_security(&self, a: Option<&str>, b: Option<&str>) -> Option<String> {
        match (
            a.and_then(|s| self.security_rank(s).map(|r| (r, s))),
            b.and_then(|s| self.security_rank(s).map(|r| (r, s))),
        ) {
            (Some((ra, sa)), Some((rb, sb))) => {
                Some(if ra >= rb { sa } else { sb }.to_string())
            }
            (Some((_, s)), None) | (None, Some((_, s))) => Some(s.to_string()),
            (None, None) => None,
        }
    }

    /// Return the fallback security level for unclassified Providers (`default_provider_security`
    /// or `security_levels[0]`).
    pub fn default_provider_security_level(&self) -> String {
        if let Some(ref def) = self.default_provider_security {
            if self.security_rank(def).is_some() {
                return def.clone();
            }
        }
        self.security_levels
            .first()
            .cloned()
            .unwrap_or_else(|| security_levels::ONLINE.to_string())
    }

    /// Classify a Provider's security level according to `provider_security` (first match wins).
    pub fn classify_provider(
        &self,
        name: &str,
        role: ProviderRole,
        executable_path: Option<&str>,
    ) -> String {
        let exe_name = executable_path.and_then(executable_basename);
        for rule in &self.provider_security {
            if let Some(ref want_name) = rule.name {
                if want_name != name {
                    continue;
                }
            }
            if let Some(want_role) = rule.role {
                if want_role != role {
                    continue;
                }
            }
            if let Some(ref want_exe_name) = rule.executable_name {
                if exe_name != Some(want_exe_name.as_str()) {
                    continue;
                }
            }
            if let Some(ref want_exe_path) = rule.executable_path {
                if executable_path != Some(want_exe_path.as_str()) {
                    continue;
                }
            }
            if self.security_rank(&rule.security).is_some() {
                return rule.security.clone();
            }
        }
        self.default_provider_security_level()
    }

    /// Compute the maximum `min_security` across all `app_security` rules matching the given identity.
    pub fn app_min_security(
        &self,
        app_id: Option<&str>,
        pid: Option<u32>,
        executable_path: Option<&str>,
    ) -> Option<String> {
        let exe_name = executable_path.and_then(executable_basename);
        let mut best: Option<String> = None;
        for rule in &self.app_security {
            if let Some(ref want_app_id) = rule.app_id {
                if app_id != Some(want_app_id.as_str()) {
                    continue;
                }
            }
            if let Some(want_pid) = rule.pid {
                if pid != Some(want_pid) {
                    continue;
                }
            }
            if let Some(ref want_exe_name) = rule.executable_name {
                if exe_name != Some(want_exe_name.as_str()) {
                    continue;
                }
            }
            if let Some(ref want_exe_path) = rule.executable_path {
                if executable_path != Some(want_exe_path.as_str()) {
                    continue;
                }
            }
            best = self.max_security(best.as_deref(), Some(&rule.min_security));
        }
        best
    }

    fn is_op_denied(&self, role: Role, op: &str, pid: u32) -> bool {
        self.denied_ops.iter().any(|(r, target_op, target_pid)| {
            target_op == op
                && (r.is_none() || *r == Some(role))
                && (target_pid.is_none() || *target_pid == Some(pid))
        })
    }
}

/// Ordered outbound directive emitted by [`Core`] for the transport layer to execute.
#[derive(Debug, Clone, PartialEq)]
pub enum CoreAction {
    /// Enqueue `{ "id": id, "ok": ok }` on `conn`.
    ReplyOk { conn: ConnId, id: u32, ok: Value },
    /// Enqueue `{ "id": id, "error": error }` on `conn`.
    ReplyError {
        conn: ConnId,
        id: u32,
        error: ApiError,
    },
    /// Enqueue a `ConsumerEvent` on Consumer connection `conn`.
    ConsumerEvent { conn: ConnId, event: ConsumerEvent },
    /// Enqueue a `ProviderEvent` on Provider connection `conn`.
    ProviderEvent { conn: ConnId, event: ProviderEvent },
    /// Purge any undelivered `context` or `live_transcript_edit` events for `session` from
    /// Provider `conn`'s queue before subsequent `target_updated` delivery (RFC §3.5, §6.3).
    PurgeProviderContext { conn: ConnId, session: String },
    /// Flush pending outbound frames and close `conn`, optionally after writing `disconnected`.
    CloseConnection {
        conn: ConnId,
        reason: Option<DisconnectedEvent>,
    },
}

#[derive(Debug, Clone)]
enum PeerHandshake {
    Consumer {
        #[allow(dead_code)]
        minor: u32,
        application: ApplicationInfo,
        features: Vec<String>,
        min_security: Option<String>,
    },
    Provider {
        #[allow(dead_code)]
        minor: u32,
        name: String,
        role: ProviderRole,
        features: Vec<String>,
        security_level: String,
    },
}

#[derive(Debug, Clone)]
struct Peer {
    role: Role,
    identity: PeerIdentity,
    hello_deadline: Option<Instant>,
    handshake: Option<PeerHandshake>,
    in_flight_ids: HashSet<u32>,
}

impl Peer {
    fn consumer_info(&self) -> Option<(&ApplicationInfo, &[String])> {
        match &self.handshake {
            Some(PeerHandshake::Consumer {
                application,
                features,
                ..
            }) => Some((application, features)),
            _ => None,
        }
    }

    fn consumer_min_security(&self) -> Option<&str> {
        match &self.handshake {
            Some(PeerHandshake::Consumer { min_security, .. }) => min_security.as_deref(),
            _ => None,
        }
    }

    fn provider_info(&self) -> Option<(&str, ProviderRole, &[String], &str)> {
        match &self.handshake {
            Some(PeerHandshake::Provider {
                name,
                role,
                features,
                security_level,
                ..
            }) => Some((name, *role, features, security_level)),
            _ => None,
        }
    }

    fn provider_role(&self) -> Option<ProviderRole> {
        match &self.handshake {
            Some(PeerHandshake::Provider { role, .. }) => Some(*role),
            _ => None,
        }
    }

    fn has_feature(&self, feature: &str) -> bool {
        match &self.handshake {
            Some(PeerHandshake::Consumer { features, .. })
            | Some(PeerHandshake::Provider { features, .. }) => {
                features.iter().any(|f| f == feature)
            }
            None => false,
        }
    }
}

#[derive(Debug, Clone)]
struct FocusState {
    instance: AppInstanceId,
    window: Option<String>,
    pid: Option<u32>,
    executable_path: Option<String>,
    #[allow(dead_code)]
    epoch: u64,
    acquired_at: Instant,
    query_used: bool,
    failed_claims: u32,
    /// Consumer connections that received `{ "active": true }` for a specific session
    /// during this focus stay and must receive one-shot `active_cleared` if it leaves `Capturing`.
    active_watchers: HashMap<ConnId, String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LifecyclePhase {
    Starting,
    Capturing,
    Processing,
    Delivering,
}

#[derive(Debug, Clone)]
struct PendingEnd {
    consumer_cmd_id: u32,
    request_id: u64,
    deadline: Instant,
}

#[derive(Debug, Clone)]
struct Session {
    id: String,
    capture_provider: ConnId,
    capture_provider_alive: bool,
    capture_provider_name: String,
    capture_provider_features: Vec<String>,
    capture_security_level: String,
    min_security: Option<String>,
    active_stage: Option<ConnId>,
    active_stage_features: Vec<String>,
    in_post_processing: bool,
    any_processor_ran: bool,
    remaining_processors: VecDeque<ConnId>,
    stage_transcript: Option<Transcript>,
    phase: LifecyclePhase,
    target: Option<ConnId>,
    start_consumer_cmd_id: Option<u32>,
    start_deadline: Option<Instant>,
    pending_offers: Vec<ConnId>,
    offer_deadline: Option<Instant>,
    pending_transcript: Option<Transcript>,
    delivery_deadline: Option<Instant>,
    status: SessionStatus,
    latest_transcript: Option<LiveTranscript>,
    last_revision: u64,
    latest_live_edit: Option<LiveTranscriptEdit>,
    last_edit_revision: u64,
    latest_context: Option<DictationContext>,
    pending_end: Option<PendingEnd>,
    last_request_id: u64,
    last_activity: Instant,
    vis_last_sent: Option<Instant>,
    vis_pending: Option<VisualizationFrame>,
    vis_flush_at: Option<Instant>,
}

impl Session {
    fn is_capturing_slot(&self) -> bool {
        matches!(
            self.phase,
            LifecyclePhase::Starting | LifecyclePhase::Capturing
        )
    }

    fn watchdog_armed(&self) -> bool {
        matches!(
            self.phase,
            LifecyclePhase::Capturing | LifecyclePhase::Processing
        )
    }

    fn next_deadline(&self) -> Option<Instant> {
        let mut earliest: Option<Instant> = None;
        let mut consider = |t: Option<Instant>| {
            if let Some(t) = t {
                earliest = Some(match earliest {
                    Some(cur) => cur.min(t),
                    None => t,
                });
            }
        };

        consider(self.start_deadline);
        consider(self.offer_deadline);
        consider(self.delivery_deadline);
        consider(self.pending_end.as_ref().map(|pe| pe.deadline));
        if self.watchdog_armed() {
            if !self.status.stalled {
                consider(Some(self.last_activity + STALL_TIMEOUT));
            }
            consider(Some(self.last_activity + PROVIDER_TIMEOUT));
        }
        if self.phase == LifecyclePhase::Capturing {
            consider(self.vis_flush_at);
        }
        earliest
    }
}

/// Complete DDP 0.1 Broker state machine.
#[derive(Default)]
pub struct Core {
    peers: HashMap<ConnId, Peer>,
    consumer_order: Vec<ConnId>,
    provider_order: Vec<ConnId>,
    pid_groups: HashMap<u32, AppInstanceId>,
    focus: Option<FocusState>,
    focus_epoch: u64,
    sessions: HashMap<String, Session>,
    next_session_seq: u64,
    pub policy: BrokerPolicy,
    pub actions: Vec<CoreAction>,
}

impl Core {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_policy(policy: BrokerPolicy) -> Self {
        Self {
            policy,
            ..Self::default()
        }
    }

    /// Take all accumulated outbound actions in exact chronological order.
    pub fn drain_actions(&mut self) -> Vec<CoreAction> {
        std::mem::take(&mut self.actions)
    }

    /// Register a newly accepted (pre-`hello`) peer connection with its kernel-verified identity.
    pub fn connect(&mut self, conn: ConnId, role: Role, mut identity: PeerIdentity, now: Instant) {
        if let Some(grouped) = self.pid_groups.get(&identity.pid) {
            identity.app_instance = grouped.clone();
        }
        self.peers.insert(
            conn,
            Peer {
                role,
                identity,
                hello_deadline: Some(now + HELLO_TIMEOUT),
                handshake: None,
                in_flight_ids: HashSet::new(),
            },
        );
    }

    /// Map a set of OS PIDs into one explicit Application Instance (used by test control hooks).
    pub fn group_pids(&mut self, app: String, pids: &[u32]) {
        let group = AppInstanceId::Group(app);
        for &pid in pids {
            self.pid_groups.insert(pid, group.clone());
        }
        for peer in self.peers.values_mut() {
            if pids.contains(&peer.identity.pid) {
                peer.identity.app_instance = group.clone();
            }
        }
        if let Some(focus) = &mut self.focus {
            if let AppInstanceId::Pid(p) = focus.instance {
                if pids.contains(&p) {
                    focus.instance = group;
                }
            }
        }
    }

    /// Resolve the effective `AppInstanceId` for `pid`, preferring explicit groups, then
    /// connected peers, then `fallback`.
    pub fn resolve_focus_instance(&self, pid: u32, fallback: AppInstanceId) -> AppInstanceId {
        if let Some(group) = self.pid_groups.get(&pid) {
            return group.clone();
        }
        if let Some(peer) = self.peers.values().find(|p| p.identity.pid == pid) {
            return peer.identity.app_instance.clone();
        }
        fallback
    }

    /// Resolve the effective `AppInstanceId` for `pid`, defaulting to `AppInstanceId::Pid(pid)`.
    pub fn instance_for_pid(&self, pid: u32) -> AppInstanceId {
        self.resolve_focus_instance(pid, AppInstanceId::Pid(pid))
    }

    /// Record initial OS focus observed at startup if no focus event has occurred yet.
    pub fn initialize_focus(&mut self, instance: AppInstanceId, window: String, now: Instant) {
        let pid = match &instance {
            AppInstanceId::Pid(p) => Some(*p),
            AppInstanceId::Group(_) => None,
        };
        self.initialize_focus_with_pid(instance, window, pid, None, now);
    }

    /// Record initial OS focus with verified PID and executable path if no focus event has occurred yet.
    pub fn initialize_focus_with_pid(
        &mut self,
        instance: AppInstanceId,
        window: String,
        pid: Option<u32>,
        executable_path: Option<String>,
        now: Instant,
    ) {
        if self.focus_epoch == 0 {
            self.observe_activation_with_pid(instance, window, pid, executable_path, now);
        }
    }

    /// Observe focus activation of `instance` / `window`.
    ///
    /// Moving focus to a DIFFERENT `AppInstanceId` is a genuine focus acquisition that bumps
    /// `focus_epoch`, cancels any prior `active_cleared` subscriptions silently, and resets
    /// `query_active` and failed-`claim` anti-probing budgets. Activating another window inside
    /// the SAME already-focused `AppInstanceId` leaves budgets and subscriptions untouched (RFC §6.3).
    pub fn observe_activation(&mut self, instance: AppInstanceId, window: String, now: Instant) {
        let pid = match &instance {
            AppInstanceId::Pid(p) => Some(*p),
            AppInstanceId::Group(_) => None,
        };
        self.observe_activation_with_pid(instance, window, pid, None, now);
    }

    /// Observe focus activation of `instance` / `window` with verified OS `pid` and `executable_path`.
    pub fn observe_activation_with_pid(
        &mut self,
        instance: AppInstanceId,
        window: String,
        pid: Option<u32>,
        executable_path: Option<String>,
        now: Instant,
    ) {
        if let Some(focus) = &mut self.focus {
            if focus.instance == instance {
                focus.window = Some(window);
                if pid.is_some() {
                    focus.pid = pid;
                    focus.executable_path = executable_path;
                }
                return;
            }
        }
        self.focus_epoch = self.focus_epoch.wrapping_add(1).max(1);
        self.focus = Some(FocusState {
            instance,
            window: Some(window),
            pid,
            executable_path,
            epoch: self.focus_epoch,
            acquired_at: now,
            query_used: false,
            failed_claims: 0,
            active_watchers: HashMap::new(),
        });
    }

    /// Observe an internal window switch inside an already-focused Application Instance.
    pub fn observe_internal_switch(
        &mut self,
        instance: AppInstanceId,
        window: String,
        now: Instant,
    ) {
        self.observe_activation(instance, window, now);
    }

    /// Observe an internal window switch with verified OS `pid` and `executable_path`.
    pub fn observe_internal_switch_with_pid(
        &mut self,
        instance: AppInstanceId,
        window: String,
        pid: Option<u32>,
        executable_path: Option<String>,
        now: Instant,
    ) {
        self.observe_activation_with_pid(instance, window, pid, executable_path, now);
    }

    /// Observe OS window deactivation; ignores stale deactivations for non-current windows.
    pub fn observe_deactivation(&mut self, instance: &AppInstanceId, window: &str) {
        if self
            .focus
            .as_ref()
            .is_some_and(|f| &f.instance == instance && f.window.as_deref() == Some(window))
        {
            self.focus = None;
        }
    }

    /// Move focus to a non-Consumer surface, silently cancelling any `active_cleared` watchers.
    pub fn clear_focus(&mut self) {
        self.focus = None;
    }

    /// Re-evaluate and update Broker-assigned `security_level` on all authenticated Providers.
    fn reclassify_connected_providers(&mut self) {
        for peer in self.peers.values_mut() {
            let exe_path = peer.identity.executable_path.as_deref();
            if let Some(PeerHandshake::Provider {
                name,
                role,
                security_level,
                ..
            }) = &mut peer.handshake
            {
                *security_level = self.policy.classify_provider(name, *role, exe_path);
            }
        }
    }

    /// Policy helpers (also exposed to the opt-in test control socket).
    pub fn policy_reset(&mut self) {
        self.policy = BrokerPolicy::default();
        self.reclassify_connected_providers();
    }

    pub fn policy_set_security_levels(&mut self, levels: Vec<String>) -> Result<(), String> {
        validate_security_level_list(&levels, "security_levels").map_err(|e| e.to_string())?;
        self.policy.security_levels = levels;
        if let Some(ref def) = self.policy.default_provider_security {
            if self.policy.security_rank(def).is_none() {
                self.policy.default_provider_security = None;
            }
        }
        self.reclassify_connected_providers();
        Ok(())
    }

    pub fn policy_set_provider_security(
        &mut self,
        provider: String,
        security: String,
    ) -> Result<(), String> {
        if self.policy.security_rank(&security).is_none() {
            return Err(format!("unknown security level '{security}'"));
        }
        self.policy.provider_security.retain(|r| {
            !(r.name.as_deref() == Some(provider.as_str())
                && r.role.is_none()
                && r.executable_name.is_none()
                && r.executable_path.is_none())
        });
        self.policy.provider_security.insert(
            0,
            ProviderSecurityRule {
                name: Some(provider),
                role: None,
                executable_name: None,
                executable_path: None,
                security,
            },
        );
        self.reclassify_connected_providers();
        Ok(())
    }

    pub fn policy_set_app_security(
        &mut self,
        pid: u32,
        min_security: Option<String>,
    ) -> Result<(), String> {
        let normalized = min_security.filter(|s| !s.is_empty());
        if let Some(ref lvl) = normalized {
            if self.policy.security_rank(lvl).is_none() {
                return Err(format!("unknown security level '{lvl}'"));
            }
        }
        self.policy.app_security.retain(|r| {
            !(r.pid == Some(pid)
                && r.app_id.is_none()
                && r.executable_name.is_none()
                && r.executable_path.is_none())
        });
        if let Some(lvl) = normalized {
            self.policy.app_security.push(AppSecurityRule {
                app_id: None,
                executable_name: None,
                executable_path: None,
                pid: Some(pid),
                min_security: lvl,
            });
        }
        Ok(())
    }

    pub fn policy_deny_op(&mut self, role: Option<Role>, target_op: String, pid: Option<u32>) {
        self.policy.denied_ops.push((role, target_op, pid));
    }

    pub fn policy_deny_feature(&mut self, feature: String) {
        self.policy.denied_features.insert(feature);
    }

    pub fn policy_omit_target(&mut self, omit: bool) {
        self.policy.omit_target = omit;
    }

    pub fn policy_reject_end(&mut self, reject: bool) {
        self.policy.policy_reject_end = reject;
    }

    pub fn policy_set_max_sessions(&mut self, value: usize) {
        self.policy.max_sessions = value;
    }

    pub fn policy_set_max_conns(&mut self, value: usize) {
        self.policy.max_conns = value;
    }

    /// Initiate a Broker-triggered dictation (`start_session(captured: false, features: [])`, RFC §7.2).
    pub fn trigger_start(&mut self, now: Instant) -> Result<String, ApiError> {
        if self.sessions.len() >= self.policy.max_sessions {
            return Err(ApiError::new(
                error_codes::LIMIT_EXCEEDED,
                "concurrent session limit reached",
            ));
        }
        if self.sessions.values().any(Session::is_capturing_slot) {
            return Err(ApiError::new(
                error_codes::OTHER_DICTATION_ACTIVE,
                "another dictation session is currently starting or capturing",
            ));
        }
        let focused_min = self.focused_app_min_security();
        let (provider_id, provider_name, provider_features, provider_security) =
            self.select_capture_provider(focused_min.as_deref())?;

        let session_id = self.alloc_session_id();
        self.sessions.insert(
            session_id.clone(),
            Session {
                id: session_id.clone(),
                capture_provider: provider_id.clone(),
                capture_provider_alive: true,
                capture_provider_name: provider_name,
                capture_provider_features: provider_features.clone(),
                capture_security_level: provider_security,
                min_security: focused_min,
                active_stage: Some(provider_id.clone()),
                active_stage_features: provider_features,
                in_post_processing: false,
                any_processor_ran: false,
                remaining_processors: VecDeque::new(),
                stage_transcript: None,
                phase: LifecyclePhase::Starting,
                target: None,
                start_consumer_cmd_id: None,
                start_deadline: Some(now + START_TIMEOUT),
                pending_offers: Vec::new(),
                offer_deadline: None,
                pending_transcript: None,
                delivery_deadline: None,
                status: SessionStatus::initial_capturing(),
                latest_transcript: None,
                last_revision: 0,
                latest_live_edit: None,
                last_edit_revision: 0,
                latest_context: None,
                pending_end: None,
                last_request_id: 0,
                last_activity: now,
                vis_last_sent: None,
                vis_pending: None,
                vis_flush_at: None,
            },
        );
        self.emit_provider(
            &provider_id,
            ProviderEvent::StartSession {
                session: session_id.clone(),
                captured: false,
                target: None,
                context: None,
                features: Vec::new(),
                reason: Some(start_reasons::BROKER_TRIGGER.into()),
            },
        );
        Ok(session_id)
    }

    /// Return the earliest deadline across all un-hello'd peers and active sessions, or `None`
    /// when idle (allowing the expiry thread to block indefinitely with zero idle wakeups).
    pub fn next_deadline(&self) -> Option<Instant> {
        let mut earliest: Option<Instant> = None;
        let mut consider = |t: Option<Instant>| {
            if let Some(t) = t {
                earliest = Some(match earliest {
                    Some(cur) => cur.min(t),
                    None => t,
                });
            }
        };

        for peer in self.peers.values() {
            consider(peer.hello_deadline);
        }
        for session in self.sessions.values() {
            consider(session.next_deadline());
        }
        earliest
    }

    /// Process all expired deadlines as of `now`.
    pub fn expire_at(&mut self, now: Instant) {
        // 1. HELLO_TIMEOUT on un-hello'd peers (RFC §4.1).
        let expired_hellos: Vec<ConnId> = self
            .peers
            .iter()
            .filter(|(_, p)| p.hello_deadline.is_some_and(|d| d <= now))
            .map(|(id, _)| id.clone())
            .collect();
        for conn in expired_hellos {
            self.actions.push(CoreAction::CloseConnection {
                conn: conn.clone(),
                reason: None,
            });
            self.disconnect(&conn, now);
        }

        // Collect session IDs in deterministic order before mutating.
        let mut session_ids: Vec<String> = self.sessions.keys().cloned().collect();
        session_ids.sort();

        for sid in session_ids {
            let Some(session) = self.sessions.get(&sid) else {
                continue;
            };

            // 2. START_TIMEOUT (5 s, RFC §6.2, §7.2).
            if session.start_deadline.is_some_and(|d| d <= now) {
                let s = self.sessions.remove(&sid).unwrap();
                if s.capture_provider_alive && self.peers.contains_key(&s.capture_provider) {
                    self.emit_provider(
                        &s.capture_provider,
                        ProviderEvent::Ended {
                            session: sid.clone(),
                            code: ended_codes::TIMEOUT.into(),
                            message: Some("start_session timed out".into()),
                        },
                    );
                }
                if let (Some(target), Some(cmd_id)) = (s.target, s.start_consumer_cmd_id) {
                    self.reply_error(
                        &target,
                        cmd_id,
                        ApiError::new(
                            error_codes::PROVIDER_UNAVAILABLE,
                            "provider did not confirm start_session before START_TIMEOUT",
                        ),
                    );
                }
                continue;
            }

            // 3. PROVIDER_TIMEOUT (30 s, RFC §5.4.3, §7.5) — check BEFORE STALL_TIMEOUT / END_INTENT_TIMEOUT.
            if session.watchdog_armed() && session.last_activity + PROVIDER_TIMEOUT <= now {
                if session.in_post_processing {
                    let timed_out_proc = session.active_stage.clone();
                    let fallback = session
                        .stage_transcript
                        .clone()
                        .expect("stage_transcript present in post-processing");
                    if let Some(proc_id) = timed_out_proc {
                        if self.peers.contains_key(&proc_id) {
                            self.emit_provider(
                                &proc_id,
                                ProviderEvent::Ended {
                                    session: sid.clone(),
                                    code: ended_codes::TIMEOUT.into(),
                                    message: Some("processor timed out".into()),
                                },
                            );
                        }
                    }
                    self.advance_pipeline(&sid, fallback, now);
                    if !self.sessions.contains_key(&sid) {
                        continue;
                    }
                } else {
                    let s = self.sessions.remove(&sid).unwrap();
                    if s.phase == LifecyclePhase::Capturing {
                        self.notify_active_cleared(&sid, None);
                    }
                    if let Some(target) = &s.target {
                        if let Some(pe) = &s.pending_end {
                            self.reply_error(
                                target,
                                pe.consumer_cmd_id,
                                ApiError::new(
                                    error_codes::INVALID_STATE,
                                    "session terminated due to provider timeout",
                                ),
                            );
                        }
                        self.emit_consumer(
                            target,
                            ConsumerEvent::Ended {
                                session: sid.clone(),
                                code: ended_codes::TIMEOUT.into(),
                                message: Some("provider timed out".into()),
                            },
                        );
                    } else {
                        for offered in &s.pending_offers {
                            self.emit_consumer(
                                offered,
                                ConsumerEvent::Ended {
                                    session: sid.clone(),
                                    code: ended_codes::TIMEOUT.into(),
                                    message: Some("provider timed out".into()),
                                },
                            );
                        }
                    }
                    if s.capture_provider_alive && self.peers.contains_key(&s.capture_provider) {
                        self.emit_provider(
                            &s.capture_provider,
                            ProviderEvent::Ended {
                                session: sid,
                                code: ended_codes::TIMEOUT.into(),
                                message: Some("provider timed out".into()),
                            },
                        );
                    }
                    continue;
                }
            }

            let Some(session) = self.sessions.get(&sid) else {
                continue;
            };

            // 4. DELIVERY_TIMEOUT (10 s, RFC §6.4, §7.4).
            if session.delivery_deadline.is_some_and(|d| d <= now) {
                let s = self.sessions.remove(&sid).unwrap();
                if let Some(target) = &s.target {
                    self.emit_consumer(
                        target,
                        ConsumerEvent::Ended {
                            session: sid.clone(),
                            code: ended_codes::TIMEOUT.into(),
                            message: Some("delivery acknowledgement timed out".into()),
                        },
                    );
                }
                if s.capture_provider_alive && self.peers.contains_key(&s.capture_provider) {
                    self.emit_provider(
                        &s.capture_provider,
                        ProviderEvent::Finished {
                            session: sid,
                            applied: false,
                            transcript: None,
                            message: Some("delivery timed out".into()),
                        },
                    );
                }
                continue;
            }

            // 5. OFFER_TIMEOUT (5 s, RFC §6.2, §7.3).
            if session.offer_deadline.is_some_and(|d| d <= now) {
                let s = self.sessions.get_mut(&sid).unwrap();
                let expired_offers = std::mem::take(&mut s.pending_offers);
                s.offer_deadline = None;
                let phase = s.phase;
                let in_post = s.in_post_processing;
                let capture_alive = s.capture_provider_alive;
                let capture_provider = s.capture_provider.clone();
                let active_stage = s.active_stage.clone();
                for offered in expired_offers {
                    self.emit_consumer(
                        &offered,
                        ConsumerEvent::Ended {
                            session: sid.clone(),
                            code: ended_codes::OFFER_EXPIRED.into(),
                            message: Some("offer timed out".into()),
                        },
                    );
                }
                if phase == LifecyclePhase::Delivering {
                    let s = self.sessions.remove(&sid).unwrap();
                    if s.capture_provider_alive && self.peers.contains_key(&s.capture_provider) {
                        self.emit_provider(
                            &s.capture_provider,
                            ProviderEvent::Finished {
                                session: sid,
                                applied: false,
                                transcript: if s.any_processor_ran {
                                    s.pending_transcript
                                } else {
                                    None
                                },
                                message: Some("offer timed out".into()),
                            },
                        );
                    }
                    continue;
                } else if in_post && !capture_alive {
                    self.sessions.remove(&sid);
                    if let Some(proc_id) = active_stage {
                        if self.peers.contains_key(&proc_id) {
                            self.emit_provider(
                                &proc_id,
                                ProviderEvent::Ended {
                                    session: sid,
                                    code: ended_codes::PROVIDER_DISCONNECTED.into(),
                                    message: None,
                                },
                            );
                        }
                    }
                    continue;
                } else {
                    if capture_alive && self.peers.contains_key(&capture_provider) {
                        self.emit_provider(
                            &capture_provider,
                            ProviderEvent::TargetUpdated {
                                session: sid.clone(),
                                captured: false,
                                target: None,
                                context: None,
                                features: Vec::new(),
                            },
                        );
                    }
                    if in_post {
                        if let Some(proc_id) = active_stage {
                            if self.peers.contains_key(&proc_id) {
                                self.emit_provider(
                                    &proc_id,
                                    ProviderEvent::TargetUpdated {
                                        session: sid.clone(),
                                        captured: false,
                                        target: None,
                                        context: None,
                                        features: Vec::new(),
                                    },
                                );
                            }
                        }
                    }
                }
            }

            // 6. END_INTENT_TIMEOUT (5 s, RFC §6.4).
            if self
                .sessions
                .get(&sid)
                .and_then(|s| s.pending_end.as_ref())
                .is_some_and(|pe| pe.deadline <= now)
            {
                let s = self.sessions.get_mut(&sid).unwrap();
                let pe = s.pending_end.take().unwrap();
                let target = s.target.clone();
                if let Some(target) = target {
                    self.reply_ok(
                        &target,
                        pe.consumer_cmd_id,
                        &EndReply {
                            accepted: false,
                            code: Some(end_reject_codes::TIMEOUT.into()),
                            message: Some("end confirmation timed out".into()),
                        },
                    );
                }
            }

            // 7. STALL_TIMEOUT (1 s, RFC §5.4.3).
            if self
                .sessions
                .get(&sid)
                .is_some_and(|s| s.watchdog_armed() && !s.status.stalled && s.last_activity + STALL_TIMEOUT <= now)
            {
                let s = self.sessions.get_mut(&sid).unwrap();
                s.status.stalled = true;
                let status = s.status.clone();
                let target = s.target.clone();
                if let Some(target) = target {
                    self.emit_consumer(
                        &target,
                        ConsumerEvent::Status {
                            session: sid.clone(),
                            status,
                        },
                    );
                }
            }

            // 8. Coalesced visualization throttle flush (`<= 30 Hz`, RFC §5.4.1).
            if self.sessions.get(&sid).is_some_and(|s| {
                s.phase == LifecyclePhase::Capturing && s.vis_flush_at.is_some_and(|t| t <= now)
            }) {
                let s = self.sessions.get_mut(&sid).unwrap();
                s.vis_flush_at = None;
                let frame = s.vis_pending.take();
                let target = s.target.clone();
                if let (Some(frame), Some(target)) = (frame, target) {
                    s.vis_last_sent = Some(now);
                    if self.peer_has_feature(&target, FEATURE_VISUALIZATION) {
                        self.emit_consumer(
                            &target,
                            ConsumerEvent::Visualization {
                                session: sid,
                                frame,
                            },
                        );
                    }
                }
            }
        }
    }

    /// Handle peer disconnection per the full disconnect matrix (RFC §5.2).
    pub fn disconnect(&mut self, conn: &str, now: Instant) {
        self.peers.remove(conn);
        self.consumer_order.retain(|id| id != conn);
        self.provider_order.retain(|id| id != conn);
        if let Some(focus) = &mut self.focus {
            focus.active_watchers.remove(conn);
        }
        for s in self.sessions.values_mut() {
            s.remaining_processors.retain(|id| id != conn);
        }

        let mut affected: Vec<String> = self
            .sessions
            .iter()
            .filter(|(_, s)| {
                (s.capture_provider_alive && s.capture_provider == conn)
                    || s.active_stage.as_deref() == Some(conn)
                    || s.target.as_deref() == Some(conn)
                    || s.pending_offers.iter().any(|c| c == conn)
            })
            .map(|(id, _)| id.clone())
            .collect();
        affected.sort();

        for sid in affected {
            let Some(session) = self.sessions.get(&sid) else {
                continue;
            };
            let is_active_processor =
                session.in_post_processing && session.active_stage.as_deref() == Some(conn);
            let is_capture_provider =
                session.capture_provider_alive && session.capture_provider == conn;
            let is_target = session.target.as_deref() == Some(conn);
            let is_offered = session.pending_offers.iter().any(|c| c == conn);
            let phase = session.phase;

            if is_active_processor {
                let fallback = session
                    .stage_transcript
                    .clone()
                    .expect("stage_transcript present in post-processing");
                self.advance_pipeline(&sid, fallback, now);
            } else if is_capture_provider {
                let in_post = session.in_post_processing;
                let has_consumer_or_offer =
                    session.target.is_some() || !session.pending_offers.is_empty();
                match (phase, in_post) {
                    (LifecyclePhase::Starting, _) => {
                        let s = self.sessions.remove(&sid).unwrap();
                        if let (Some(target), Some(cmd_id)) = (s.target, s.start_consumer_cmd_id) {
                            self.reply_error(
                                &target,
                                cmd_id,
                                ApiError::new(
                                    error_codes::PROVIDER_UNAVAILABLE,
                                    "provider disconnected while starting session",
                                ),
                            );
                        }
                    }
                    (LifecyclePhase::Capturing | LifecyclePhase::Processing, false) => {
                        let s = self.sessions.remove(&sid).unwrap();
                        if phase == LifecyclePhase::Capturing {
                            self.notify_active_cleared(&sid, None);
                        }
                        if let Some(target) = &s.target {
                            if let Some(pe) = &s.pending_end {
                                self.reply_error(
                                    target,
                                    pe.consumer_cmd_id,
                                    ApiError::new(
                                        error_codes::INVALID_STATE,
                                        "provider disconnected",
                                    ),
                                );
                            }
                            self.emit_consumer(
                                target,
                                ConsumerEvent::Ended {
                                    session: sid,
                                    code: ended_codes::PROVIDER_DISCONNECTED.into(),
                                    message: None,
                                },
                            );
                        } else {
                            for offered in &s.pending_offers {
                                self.emit_consumer(
                                    offered,
                                    ConsumerEvent::Ended {
                                        session: sid.clone(),
                                        code: ended_codes::PROVIDER_DISCONNECTED.into(),
                                        message: None,
                                    },
                                );
                            }
                        }
                    }
                    (LifecyclePhase::Capturing | LifecyclePhase::Processing, true) => {
                        if has_consumer_or_offer {
                            // RFC §5.2: Keep session running so post-processing delivers to Consumer.
                            if let Some(s) = self.sessions.get_mut(&sid) {
                                s.capture_provider_alive = false;
                            }
                        } else {
                            let s = self.sessions.remove(&sid).unwrap();
                            if let Some(proc_id) = s.active_stage {
                                if self.peers.contains_key(&proc_id) {
                                    self.emit_provider(
                                        &proc_id,
                                        ProviderEvent::Ended {
                                            session: sid,
                                            code: ended_codes::PROVIDER_DISCONNECTED.into(),
                                            message: None,
                                        },
                                    );
                                }
                            }
                        }
                    }
                    (LifecyclePhase::Delivering, _) => {
                        // RFC §5.2: Keep session in Delivering until offer/delivery resolves
                        // because the Broker already holds the final transcript.
                        if let Some(s) = self.sessions.get_mut(&sid) {
                            s.capture_provider_alive = false;
                        }
                    }
                }
            } else if is_target {
                let s = self.sessions.remove(&sid).unwrap();
                match phase {
                    LifecyclePhase::Starting
                    | LifecyclePhase::Capturing
                    | LifecyclePhase::Processing => {
                        if phase == LifecyclePhase::Capturing {
                            self.notify_active_cleared(&sid, None);
                        }
                        if s.in_post_processing {
                            if let Some(proc_id) = &s.active_stage {
                                if self.peers.contains_key(proc_id) {
                                    self.emit_provider(
                                        proc_id,
                                        ProviderEvent::Ended {
                                            session: sid.clone(),
                                            code: ended_codes::CONSUMER_DISCONNECTED.into(),
                                            message: None,
                                        },
                                    );
                                }
                            }
                        }
                        if s.capture_provider_alive && self.peers.contains_key(&s.capture_provider) {
                            self.emit_provider(
                                &s.capture_provider,
                                ProviderEvent::Ended {
                                    session: sid,
                                    code: ended_codes::CONSUMER_DISCONNECTED.into(),
                                    message: None,
                                },
                            );
                        }
                    }
                    LifecyclePhase::Delivering => {
                        if s.capture_provider_alive && self.peers.contains_key(&s.capture_provider) {
                            self.emit_provider(
                                &s.capture_provider,
                                ProviderEvent::Finished {
                                    session: sid,
                                    applied: false,
                                    transcript: None,
                                    message: Some("consumer disconnected".into()),
                                },
                            );
                        }
                    }
                }
            } else if is_offered {
                let s = self.sessions.get_mut(&sid).unwrap();
                s.pending_offers.retain(|c| c != conn);
                if s.pending_offers.is_empty() && s.target.is_none() {
                    s.offer_deadline = None;
                    let in_post = s.in_post_processing;
                    let capture_alive = s.capture_provider_alive;
                    let capture_provider = s.capture_provider.clone();
                    let active_stage = s.active_stage.clone();
                    if phase == LifecyclePhase::Delivering {
                        let s = self.sessions.remove(&sid).unwrap();
                        if s.capture_provider_alive && self.peers.contains_key(&s.capture_provider) {
                            self.emit_provider(
                                &s.capture_provider,
                                ProviderEvent::Finished {
                                    session: sid,
                                    applied: false,
                                    transcript: if s.any_processor_ran {
                                        s.pending_transcript
                                    } else {
                                        None
                                    },
                                    message: Some("offered consumer disconnected".into()),
                                },
                            );
                        }
                    } else if in_post && !capture_alive {
                        self.sessions.remove(&sid);
                        if let Some(proc_id) = active_stage {
                            if self.peers.contains_key(&proc_id) {
                                self.emit_provider(
                                    &proc_id,
                                    ProviderEvent::Ended {
                                        session: sid,
                                        code: ended_codes::PROVIDER_DISCONNECTED.into(),
                                        message: None,
                                    },
                                );
                            }
                        }
                    } else {
                        if capture_alive && self.peers.contains_key(&capture_provider) {
                            self.emit_provider(
                                &capture_provider,
                                ProviderEvent::TargetUpdated {
                                    session: sid.clone(),
                                    captured: false,
                                    target: None,
                                    context: None,
                                    features: Vec::new(),
                                },
                            );
                        }
                        if in_post {
                            if let Some(proc_id) = active_stage {
                                if self.peers.contains_key(&proc_id) {
                                    self.emit_provider(
                                        &proc_id,
                                        ProviderEvent::TargetUpdated {
                                            session: sid,
                                            captured: false,
                                            target: None,
                                            context: None,
                                            features: Vec::new(),
                                        },
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    /// Process one structurally valid peer command envelope `{ id, op, ... }`.
    pub fn handle_raw_command(&mut self, conn: &str, cmd: RawCommand, now: Instant) {
        let Some(peer) = self.peers.get_mut(conn) else {
            return;
        };

        // RFC §3.5: Duplicate in-flight command `id` is a protocol error and closes connection.
        if !peer.in_flight_ids.insert(cmd.id) {
            self.actions.push(CoreAction::CloseConnection {
                conn: conn.to_string(),
                reason: Some(DisconnectedEvent {
                    code: disconnected_codes::PROTOCOL_ERROR.into(),
                    message: Some("duplicate in-flight command id".into()),
                }),
            });
            self.disconnect(conn, now);
            return;
        }

        let role = peer.role;
        let handshook = peer.handshake.is_some();

        if !handshook {
            self.handle_pre_hello(conn, role, cmd, now);
            return;
        }

        // RFC §4.1: Duplicate hello after success MUST fail invalid_state BEFORE inspecting payload.
        if cmd.op == "hello" {
            self.reply_error(
                conn,
                cmd.id,
                ApiError::new(error_codes::INVALID_STATE, "hello handshake already completed"),
            );
            return;
        }

        match role {
            Role::Consumer => match cmd.parse_consumer_request() {
                Ok(req) => self.handle_consumer_request(conn, cmd.id, req, now),
                Err(err) => self.reply_error(conn, cmd.id, err.into_api_error()),
            },
            Role::Provider => match cmd.parse_provider_request() {
                Ok(req) => self.handle_provider_request(conn, cmd.id, req, now),
                Err(err) => self.reply_error(conn, cmd.id, err.into_api_error()),
            },
        }
    }

    fn handle_pre_hello(&mut self, conn: &str, role: Role, cmd: RawCommand, now: Instant) {
        if cmd.op != "hello" {
            self.reply_error(
                conn,
                cmd.id,
                ApiError::new(
                    error_codes::NOT_AUTHORIZED,
                    "hello handshake must complete before sending other commands",
                ),
            );
            return;
        }

        // RFC §4.1: Inspect hello.major BEFORE applying the 0.1 schema.
        match cmd.check_hello_major() {
            HelloMajorCheck::ValidZero => {}
            HelloMajorCheck::Invalid => {
                self.reply_error(
                    conn,
                    cmd.id,
                    ApiError::new(
                        error_codes::INVALID_ARGUMENT,
                        "hello.major is required and must be a uint32",
                    ),
                );
                return;
            }
            HelloMajorCheck::UnsupportedMajor(other) => {
                self.reply_error(
                    conn,
                    cmd.id,
                    ApiError::new(
                        error_codes::UNSUPPORTED_VERSION,
                        format!("unsupported protocol major version {other}; expected {PROTOCOL_MAJOR}"),
                    ),
                );
                self.actions.push(CoreAction::CloseConnection {
                    conn: conn.to_string(),
                    reason: None,
                });
                self.disconnect(conn, now);
                return;
            }
        }

        let parsed = match role {
            Role::Consumer => match cmd.parse_consumer_request() {
                Ok(ConsumerRequest::Hello {
                    minor,
                    application,
                    features,
                    min_security,
                    ..
                }) => Ok((minor, features, Some(application), min_security, None, None)),
                Ok(_) => Err(CommandParseError::InvalidArgument("expected hello".into())),
                Err(e) => Err(e),
            },
            Role::Provider => match cmd.parse_provider_request() {
                Ok(ProviderRequest::Hello {
                    minor,
                    name,
                    role: provider_role,
                    features,
                    ..
                }) => Ok((
                    minor,
                    features,
                    None,
                    None,
                    Some(name),
                    Some(provider_role.unwrap_or_default()),
                )),
                Ok(_) => Err(CommandParseError::InvalidArgument("expected hello".into())),
                Err(e) => Err(e),
            },
        };

        let (
            peer_minor,
            peer_features,
            application,
            consumer_min_security,
            provider_name,
            provider_role,
        ) = match parsed {
            Ok(v) => v,
            Err(err) => {
                self.reply_error(conn, cmd.id, err.into_api_error());
                return;
            }
        };

        // RFC §5.5 & §6.1: Validate Consumer hello.min_security against Broker security_levels;
        // fail closed with invalid_argument while keeping the connection open until HELLO_TIMEOUT.
        if let Some(ref level) = consumer_min_security {
            if self.policy.security_rank(level).is_none() {
                self.reply_error(
                    conn,
                    cmd.id,
                    ApiError::new(
                        error_codes::INVALID_ARGUMENT,
                        format!("unknown min_security level '{level}'"),
                    ),
                );
                return;
            }
        }

        // RFC §4.1: Enforce connection limit; if exceeded on hello, reply limit_exceeded AND close.
        let authed_for_role = self
            .peers
            .values()
            .filter(|p| p.role == role && p.handshake.is_some())
            .count();
        if authed_for_role >= self.policy.max_conns {
            self.reply_error(
                conn,
                cmd.id,
                ApiError::new(error_codes::LIMIT_EXCEEDED, "connection limit exceeded"),
            );
            self.actions.push(CoreAction::CloseConnection {
                conn: conn.to_string(),
                reason: None,
            });
            self.disconnect(conn, now);
            return;
        }

        let effective_minor = PROTOCOL_MINOR.min(peer_minor);
        // RFC §4.3 & §7.1: Strip capture-only features for processor Providers and strip
        // `live_transcript_edit` whenever `live_transcript` is not negotiated.
        let mut negotiated: Vec<String> = peer_features
            .into_iter()
            .filter(|f| {
                let allowed_by_role = match (role, provider_role) {
                    (Role::Provider, Some(ProviderRole::Processor)) => {
                        PROCESSING_FEATURES.contains(&f.as_str())
                    }
                    _ => CORE_FEATURES.contains(&f.as_str()),
                };
                allowed_by_role && !self.policy.denied_features.contains(f)
            })
            .collect();
        if !negotiated.iter().any(|f| f == FEATURE_LIVE_TRANSCRIPT) {
            negotiated.retain(|f| f != FEATURE_LIVE_TRANSCRIPT_EDIT);
        }

        let provider_security = if role == Role::Provider {
            let exe_path = self
                .peers
                .get(conn)
                .and_then(|p| p.identity.executable_path.as_deref());
            Some(self.policy.classify_provider(
                provider_name.as_deref().unwrap(),
                provider_role.unwrap_or_default(),
                exe_path,
            ))
        } else {
            None
        };

        let peer = self.peers.get_mut(conn).unwrap();
        peer.hello_deadline = None;
        peer.handshake = Some(match role {
            Role::Consumer => PeerHandshake::Consumer {
                minor: effective_minor,
                application: application.unwrap(),
                features: negotiated.clone(),
                min_security: consumer_min_security,
            },
            Role::Provider => PeerHandshake::Provider {
                minor: effective_minor,
                name: provider_name.unwrap(),
                role: provider_role.unwrap_or_default(),
                features: negotiated.clone(),
                security_level: provider_security.unwrap(),
            },
        });
        match role {
            Role::Consumer => self.consumer_order.push(conn.to_string()),
            Role::Provider => self.provider_order.push(conn.to_string()),
        }

        let announced_levels = self.policy.security_levels.clone();
        self.reply_ok(
            conn,
            cmd.id,
            &HelloReply {
                major: PROTOCOL_MAJOR,
                minor: effective_minor,
                features: negotiated,
                security_levels: Some(announced_levels),
            },
        );
    }

    fn handle_consumer_request(
        &mut self,
        conn: &str,
        cmd_id: u32,
        req: ConsumerRequest,
        now: Instant,
    ) {
        match req {
            ConsumerRequest::Hello { .. } => {
                self.reply_error(
                    conn,
                    cmd_id,
                    ApiError::new(error_codes::INVALID_STATE, "hello already completed"),
                );
            }
            ConsumerRequest::SetSecurity { min_security } => {
                self.consumer_set_security(conn, cmd_id, min_security);
            }
            ConsumerRequest::Start {
                context,
                min_security,
            } => self.consumer_start(conn, cmd_id, context, min_security, now),
            ConsumerRequest::Accept { session, context } => {
                self.consumer_accept(conn, cmd_id, session, context, now);
            }
            ConsumerRequest::Decline {
                session,
                min_security,
            } => self.consumer_decline(conn, cmd_id, session, min_security, now),
            ConsumerRequest::QueryActive => self.consumer_query_active(conn, cmd_id, now),
            ConsumerRequest::Claim {
                context,
                min_security,
            } => self.consumer_claim(conn, cmd_id, context, min_security),
            ConsumerRequest::Context { session, context } => {
                self.consumer_context(conn, cmd_id, session, context);
            }
            ConsumerRequest::LiveTranscriptEdit { session, edit } => {
                self.consumer_live_transcript_edit(conn, cmd_id, session, edit);
            }
            ConsumerRequest::End { session } => self.consumer_end(conn, cmd_id, session, now),
            ConsumerRequest::Ack {
                session,
                applied,
                message,
            } => self.consumer_ack(conn, cmd_id, session, applied, message),
            ConsumerRequest::Cancel {
                session,
                code,
                message,
            } => self.consumer_cancel(conn, cmd_id, session, code, message),
        }
    }

    fn consumer_set_security(
        &mut self,
        conn: &str,
        cmd_id: u32,
        min_security: Option<String>,
    ) {
        let Some(pid) = self.peers.get(conn).map(|p| p.identity.pid) else {
            return;
        };

        if self.policy.is_op_denied(Role::Consumer, "set_security", pid) {
            self.reply_error(
                conn,
                cmd_id,
                ApiError::new(
                    error_codes::NOT_AUTHORIZED,
                    "set_security disallowed by policy",
                ),
            );
            return;
        }

        if let Some(ref lvl) = min_security {
            if self.policy.security_rank(lvl).is_none() {
                self.reply_error(
                    conn,
                    cmd_id,
                    ApiError::new(
                        error_codes::INVALID_ARGUMENT,
                        format!("unknown min_security level '{lvl}'"),
                    ),
                );
                return;
            }
        }

        if let Some(peer) = self.peers.get_mut(conn) {
            if let Some(PeerHandshake::Consumer {
                min_security: standing,
                ..
            }) = &mut peer.handshake
            {
                *standing = min_security.clone();
            }
        }

        // RFC §6.1: Raise (never lower) session.min_security on all non-terminal sessions owned by conn.
        if let Some(ref lvl) = min_security {
            for s in self.sessions.values_mut() {
                if s.target.as_deref() == Some(conn) {
                    s.min_security = self.policy.max_security(s.min_security.as_deref(), Some(lvl));
                }
            }
        }

        self.reply_ok(conn, cmd_id, &EmptyOk {});
    }

    fn consumer_start(
        &mut self,
        conn: &str,
        cmd_id: u32,
        context: Option<DictationContext>,
        min_security: Option<String>,
        now: Instant,
    ) {
        let Some(peer) = self.peers.get(conn) else {
            return;
        };
        let pid = peer.identity.pid;
        let caller_instance = peer.identity.app_instance.clone();
        let caller_standing = peer.consumer_min_security().map(str::to_string);
        let (app_info, consumer_features) = match peer.consumer_info() {
            Some((a, f)) => (a.clone(), f.to_vec()),
            None => return,
        };

        // 1. Local policy check.
        if self.policy.is_op_denied(Role::Consumer, "start", pid) {
            self.reply_error(
                conn,
                cmd_id,
                ApiError::new(error_codes::NOT_AUTHORIZED, "start disallowed by policy"),
            );
            return;
        }

        // 2. OS focus check BEFORE session state (RFC §6.2, §9.2).
        if !self.is_instance_focused(&caller_instance) {
            self.reply_error(
                conn,
                cmd_id,
                ApiError::new(
                    error_codes::NOT_FOCUSED,
                    "calling application instance does not hold desktop focus",
                ),
            );
            return;
        }

        // 3. Context feature check and min_security membership validation.
        if context.is_some() && !consumer_features.iter().any(|f| f == FEATURE_CONTEXT) {
            self.reply_error(
                conn,
                cmd_id,
                ApiError::new(
                    error_codes::UNSUPPORTED_FEATURE,
                    "context feature was not negotiated in hello",
                ),
            );
            return;
        }
        if let Some(ref req_min) = min_security {
            if self.policy.security_rank(req_min).is_none() {
                self.reply_error(
                    conn,
                    cmd_id,
                    ApiError::new(
                        error_codes::INVALID_ARGUMENT,
                        format!("unknown min_security level '{req_min}'"),
                    ),
                );
                return;
            }
        }

        // 4. Concurrent session limit check.
        if self.sessions.len() >= self.policy.max_sessions {
            self.reply_error(
                conn,
                cmd_id,
                ApiError::new(
                    error_codes::LIMIT_EXCEEDED,
                    "concurrent session limit reached",
                ),
            );
            return;
        }

        // 5. Exclusive capture slot check.
        if let Some(active) = self.sessions.values().find(|s| s.is_capturing_slot()) {
            let owned_by_caller_instance = active
                .target
                .as_deref()
                .and_then(|t| self.peers.get(t))
                .is_some_and(|p| p.identity.app_instance == caller_instance);
            if owned_by_caller_instance {
                self.reply_error(
                    conn,
                    cmd_id,
                    ApiError::new(
                        error_codes::INVALID_STATE,
                        "this application instance already owns an active capturing session",
                    ),
                );
            } else {
                self.reply_error(
                    conn,
                    cmd_id,
                    ApiError::new(
                        error_codes::OTHER_DICTATION_ACTIVE,
                        "another dictation session is currently capturing",
                    ),
                );
            }
            return;
        }

        // 6. Capture Provider availability & security check (RFC §5.5, §6.2).
        let focused_min = self.focused_app_min_security();
        let eff_min = self
            .policy
            .max_security(caller_standing.as_deref(), min_security.as_deref());
        let eff_min = self
            .policy
            .max_security(eff_min.as_deref(), focused_min.as_deref());

        let (provider_id, provider_name, provider_features, provider_security) =
            match self.select_capture_provider(eff_min.as_deref()) {
                Ok(p) => p,
                Err(err) => {
                    self.reply_error(conn, cmd_id, err);
                    return;
                }
            };

        let active_features = intersect_features(&provider_features, &consumer_features);
        let target_meta = if self.policy.omit_target {
            None
        } else {
            Some(app_info)
        };
        let forwarded_context = if active_features.iter().any(|f| f == FEATURE_CONTEXT) {
            context.clone()
        } else {
            None
        };

        let session_id = self.alloc_session_id();
        self.sessions.insert(
            session_id.clone(),
            Session {
                id: session_id.clone(),
                capture_provider: provider_id.clone(),
                capture_provider_alive: true,
                capture_provider_name: provider_name,
                capture_provider_features: provider_features.clone(),
                capture_security_level: provider_security,
                min_security: eff_min,
                active_stage: Some(provider_id.clone()),
                active_stage_features: provider_features,
                in_post_processing: false,
                any_processor_ran: false,
                remaining_processors: VecDeque::new(),
                stage_transcript: None,
                phase: LifecyclePhase::Starting,
                target: Some(conn.to_string()),
                start_consumer_cmd_id: Some(cmd_id),
                start_deadline: Some(now + START_TIMEOUT),
                pending_offers: Vec::new(),
                offer_deadline: None,
                pending_transcript: None,
                delivery_deadline: None,
                status: SessionStatus::initial_capturing(),
                latest_transcript: None,
                last_revision: 0,
                latest_live_edit: None,
                last_edit_revision: 0,
                latest_context: context,
                pending_end: None,
                last_request_id: 0,
                last_activity: now,
                vis_last_sent: None,
                vis_pending: None,
                vis_flush_at: None,
            },
        );

        self.emit_provider(
            &provider_id,
            ProviderEvent::StartSession {
                session: session_id,
                captured: true,
                target: target_meta,
                context: forwarded_context,
                features: active_features,
                reason: Some(start_reasons::CONSUMER_START.into()),
            },
        );
    }

    fn consumer_accept(
        &mut self,
        conn: &str,
        cmd_id: u32,
        session: String,
        context: Option<DictationContext>,
        now: Instant,
    ) {
        let Some((app_info, consumer_features)) = self
            .peers
            .get(conn)
            .and_then(Peer::consumer_info)
            .map(|(a, f)| (a.clone(), f.to_vec()))
        else {
            return;
        };

        let Some(s) = self.sessions.get(&session) else {
            self.reply_error(
                conn,
                cmd_id,
                ApiError::new(error_codes::UNKNOWN_SESSION, "unknown session"),
            );
            return;
        };
        if s.target.as_deref() == Some(conn) {
            self.reply_error(
                conn,
                cmd_id,
                ApiError::new(
                    error_codes::INVALID_STATE,
                    "caller already owns this session",
                ),
            );
            return;
        }
        if !s.pending_offers.iter().any(|c| c == conn) {
            self.reply_error(
                conn,
                cmd_id,
                ApiError::new(error_codes::UNKNOWN_SESSION, "session is not offered to caller"),
            );
            return;
        }
        if context.is_some() && !consumer_features.iter().any(|f| f == FEATURE_CONTEXT) {
            self.reply_error(
                conn,
                cmd_id,
                ApiError::new(
                    error_codes::UNSUPPORTED_FEATURE,
                    "context feature was not negotiated in hello",
                ),
            );
            return;
        }

        let acceptor_min_security = self.consumer_effective_min_security(conn);
        let s = self.sessions.get_mut(&session).unwrap();
        let siblings: Vec<ConnId> = s
            .pending_offers
            .drain(..)
            .filter(|c| c != conn)
            .collect();
        s.offer_deadline = None;
        s.target = Some(conn.to_string());
        s.min_security = self
            .policy
            .max_security(s.min_security.as_deref(), acceptor_min_security.as_deref());

        let is_delivering = s.phase == LifecyclePhase::Delivering;
        if !is_delivering {
            s.latest_context = context.clone();
        }
        let active_features = intersect_features(&s.capture_provider_features, &consumer_features);
        let capture_provider_alive = s.capture_provider_alive;
        let capture_provider_id = s.capture_provider.clone();
        let capture_provider_name = s.capture_provider_name.clone();
        let capture_security_level = s.capture_security_level.clone();
        let in_post_processing = s.in_post_processing;
        let active_stage = s.active_stage.clone();
        let active_stage_features = s.active_stage_features.clone();
        let status = s.status.clone();
        let latest_transcript = if consumer_features
            .iter()
            .any(|f| f == FEATURE_LIVE_TRANSCRIPT)
        {
            s.latest_transcript.clone()
        } else {
            None
        };
        let last_edit_revision =
            Self::snapshot_last_edit_revision(s.last_edit_revision, &consumer_features);
        let buffered_transcript = if is_delivering {
            s.delivery_deadline = Some(now + DELIVERY_TIMEOUT);
            s.pending_transcript.take()
        } else {
            None
        };

        let target_meta = if self.policy.omit_target {
            None
        } else {
            Some(app_info)
        };
        let capture_context =
            if !is_delivering && active_features.iter().any(|f| f == FEATURE_CONTEXT) {
                context.clone()
            } else {
                None
            };

        for sibling in siblings {
            self.emit_consumer(
                &sibling,
                ConsumerEvent::Ended {
                    session: session.clone(),
                    code: ended_codes::OFFER_EXPIRED.into(),
                    message: Some("accepted by sibling connection".into()),
                },
            );
        }

        if capture_provider_alive && self.peers.contains_key(&capture_provider_id) {
            self.emit_provider(
                &capture_provider_id,
                ProviderEvent::TargetUpdated {
                    session: session.clone(),
                    captured: true,
                    target: target_meta.clone(),
                    context: capture_context,
                    features: active_features.clone(),
                },
            );
        }

        if in_post_processing {
            if let Some(proc_id) = active_stage {
                if self.peers.contains_key(&proc_id) {
                    let proc_features = Self::processor_active_features(
                        &active_stage_features,
                        &consumer_features,
                    );
                    let proc_context = if proc_features.iter().any(|f| f == FEATURE_CONTEXT) {
                        context
                    } else {
                        None
                    };
                    self.emit_provider(
                        &proc_id,
                        ProviderEvent::TargetUpdated {
                            session: session.clone(),
                            captured: true,
                            target: target_meta,
                            context: proc_context,
                            features: proc_features,
                        },
                    );
                }
            }
        }

        // RFC §3.5 & §6.2: Enqueue accept ok reply BEFORE buffered transcript event.
        self.reply_ok(
            conn,
            cmd_id,
            &SessionSnapshot {
                session: session.clone(),
                provider: capture_provider_name,
                security_level: Some(capture_security_level),
                features: active_features,
                status,
                latest_transcript,
                last_edit_revision,
            },
        );

        if let Some(transcript) = buffered_transcript {
            self.emit_consumer(
                conn,
                ConsumerEvent::Transcript {
                    session,
                    transcript,
                },
            );
        }
    }

    fn consumer_decline(
        &mut self,
        conn: &str,
        cmd_id: u32,
        session: String,
        min_security: Option<String>,
        now: Instant,
    ) {
        let Some(s) = self.sessions.get(&session) else {
            self.reply_error(
                conn,
                cmd_id,
                ApiError::new(error_codes::UNKNOWN_SESSION, "unknown session"),
            );
            return;
        };
        if s.target.as_deref() == Some(conn) {
            self.reply_error(
                conn,
                cmd_id,
                ApiError::new(
                    error_codes::INVALID_STATE,
                    "caller already owns this session",
                ),
            );
            return;
        }
        if !s.pending_offers.iter().any(|c| c == conn) {
            self.reply_error(
                conn,
                cmd_id,
                ApiError::new(error_codes::UNKNOWN_SESSION, "session is not offered to caller"),
            );
            return;
        }

        if let Some(req_min) = min_security {
            let Some(req_rank) = self.policy.security_rank(&req_min) else {
                self.reply_error(
                    conn,
                    cmd_id,
                    ApiError::new(
                        error_codes::INVALID_ARGUMENT,
                        format!("unknown min_security level '{req_min}'"),
                    ),
                );
                return;
            };
            let capture_rank = self.policy.security_rank(&s.capture_security_level);
            if capture_rank.is_some_and(|cr| req_rank <= cr) {
                self.reply_error(
                    conn,
                    cmd_id,
                    ApiError::new(
                        error_codes::INVALID_ARGUMENT,
                        format!(
                            "decline min_security '{}' must be strictly higher than provider security_level '{}'",
                            req_min, s.capture_security_level
                        ),
                    ),
                );
                return;
            }

            let caller_still_focused = self
                .peers
                .get(conn)
                .is_some_and(|p| self.is_instance_focused(&p.identity.app_instance));

            self.reply_ok(conn, cmd_id, &EmptyOk {});

            // RFC §5.5 & §6.2: Abort insecure session fail-closed (NEVER emit target_updated(false)!).
            let s = self.sessions.remove(&session).unwrap();
            for other in s.pending_offers {
                if other != conn {
                    self.emit_consumer(
                        &other,
                        ConsumerEvent::Ended {
                            session: session.clone(),
                            code: ended_codes::OFFER_EXPIRED.into(),
                            message: Some("offer rejected for insufficient security".into()),
                        },
                    );
                }
            }
            if s.phase == LifecyclePhase::Capturing {
                self.notify_active_cleared(&session, None);
            }
            if s.phase == LifecyclePhase::Delivering {
                if s.capture_provider_alive && self.peers.contains_key(&s.capture_provider) {
                    self.emit_provider(
                        &s.capture_provider,
                        ProviderEvent::Finished {
                            session: session.clone(),
                            applied: false,
                            transcript: None,
                            message: Some("declined: insufficient security".into()),
                        },
                    );
                }
            } else {
                if s.capture_provider_alive && self.peers.contains_key(&s.capture_provider) {
                    self.emit_provider(
                        &s.capture_provider,
                        ProviderEvent::Ended {
                            session: session.clone(),
                            code: ended_codes::INSUFFICIENT_SECURITY.into(),
                            message: Some("consumer requires higher provider security".into()),
                        },
                    );
                }
                if s.in_post_processing {
                    if let Some(proc_id) = &s.active_stage {
                        if proc_id != &s.capture_provider && self.peers.contains_key(proc_id) {
                            self.emit_provider(
                                proc_id,
                                ProviderEvent::Ended {
                                    session: session.clone(),
                                    code: ended_codes::INSUFFICIENT_SECURITY.into(),
                                    message: Some(
                                        "consumer requires higher provider security".into(),
                                    ),
                                },
                            );
                        }
                    }
                }
            }

            if caller_still_focused {
                let focused_min = self.focused_app_min_security();
                let switch_min = self
                    .policy
                    .max_security(Some(&req_min), focused_min.as_deref())
                    .unwrap_or(req_min);
                self.dispatch_security_switch(&switch_min, now);
            }
            return;
        }

        let s = self.sessions.get_mut(&session).unwrap();
        s.pending_offers.retain(|c| c != conn);
        let offers_empty = s.pending_offers.is_empty();
        if offers_empty {
            s.offer_deadline = None;
        }
        let phase = s.phase;
        let in_post = s.in_post_processing;
        let capture_alive = s.capture_provider_alive;
        let capture_provider = s.capture_provider.clone();
        let active_stage = s.active_stage.clone();

        self.reply_ok(conn, cmd_id, &EmptyOk {});

        if offers_empty {
            if phase == LifecyclePhase::Delivering {
                let s = self.sessions.remove(&session).unwrap();
                if s.capture_provider_alive && self.peers.contains_key(&s.capture_provider) {
                    self.emit_provider(
                        &s.capture_provider,
                        ProviderEvent::Finished {
                            session,
                            applied: false,
                            transcript: if s.any_processor_ran {
                                s.pending_transcript
                            } else {
                                None
                            },
                            message: Some("offer declined".into()),
                        },
                    );
                }
            } else if in_post && !capture_alive {
                self.sessions.remove(&session);
                if let Some(proc_id) = active_stage {
                    if self.peers.contains_key(&proc_id) {
                        self.emit_provider(
                            &proc_id,
                            ProviderEvent::Ended {
                                session,
                                code: ended_codes::PROVIDER_DISCONNECTED.into(),
                                message: None,
                            },
                        );
                    }
                }
            } else {
                if capture_alive && self.peers.contains_key(&capture_provider) {
                    self.emit_provider(
                        &capture_provider,
                        ProviderEvent::TargetUpdated {
                            session: session.clone(),
                            captured: false,
                            target: None,
                            context: None,
                            features: Vec::new(),
                        },
                    );
                }
                if in_post {
                    if let Some(proc_id) = active_stage {
                        if self.peers.contains_key(&proc_id) {
                            self.emit_provider(
                                &proc_id,
                                ProviderEvent::TargetUpdated {
                                    session,
                                    captured: false,
                                    target: None,
                                    context: None,
                                    features: Vec::new(),
                                },
                            );
                        }
                    }
                }
            }
        }
    }

    fn consumer_query_active(&mut self, conn: &str, cmd_id: u32, now: Instant) {
        let Some(peer) = self.peers.get(conn) else {
            return;
        };
        let pid = peer.identity.pid;
        let caller_instance = peer.identity.app_instance.clone();

        if self.policy.is_op_denied(Role::Consumer, "query_active", pid) {
            self.reply_error(
                conn,
                cmd_id,
                ApiError::new(error_codes::NOT_AUTHORIZED, "query_active disallowed by policy"),
            );
            return;
        }

        let focused = self
            .focus
            .as_ref()
            .is_some_and(|f| f.instance == caller_instance);
        if !focused {
            self.reply_error(
                conn,
                cmd_id,
                ApiError::new(
                    error_codes::NOT_FOCUSED,
                    "calling application instance does not hold desktop focus",
                ),
            );
            return;
        }

        let (query_used, within_window) = {
            let f = self.focus.as_ref().unwrap();
            (
                f.query_used,
                now.saturating_duration_since(f.acquired_at) <= FOCUS_QUERY_WINDOW,
            )
        };
        if query_used || !within_window {
            self.reply_error(
                conn,
                cmd_id,
                ApiError::new(
                    error_codes::QUERY_UNAVAILABLE,
                    "query_active budget spent or FOCUS_QUERY_WINDOW elapsed",
                ),
            );
            return;
        }

        // Spend query budget unconditionally (RFC §6.3).
        if let Some(f) = &mut self.focus {
            f.query_used = true;
        }

        let caller_standing = self
            .peers
            .get(conn)
            .and_then(Peer::consumer_min_security)
            .map(str::to_string);
        let focused_min = self.focused_app_min_security();
        let eff_standing_min = self
            .policy
            .max_security(caller_standing.as_deref(), focused_min.as_deref());

        let external = self
            .find_external_capturing_session(&caller_instance)
            .filter(|sid| {
                let Some(req) = eff_standing_min.as_deref() else {
                    return true;
                };
                self.sessions
                    .get(sid)
                    .is_some_and(|s| self.policy.satisfies_security(&s.capture_security_level, req))
            });
        if let Some(sid) = external {
            if let Some(f) = &mut self.focus {
                f.active_watchers.insert(conn.to_string(), sid);
            }
            self.reply_ok(conn, cmd_id, &ActiveStatusReply { active: true });
        } else {
            self.reply_ok(conn, cmd_id, &ActiveStatusReply { active: false });
        }
    }

    fn consumer_claim(
        &mut self,
        conn: &str,
        cmd_id: u32,
        context: Option<DictationContext>,
        min_security: Option<String>,
    ) {
        let Some(peer) = self.peers.get(conn) else {
            return;
        };
        let pid = peer.identity.pid;
        let caller_instance = peer.identity.app_instance.clone();
        let caller_standing = peer.consumer_min_security().map(str::to_string);
        let (app_info, consumer_features) = match peer.consumer_info() {
            Some((a, f)) => (a.clone(), f.to_vec()),
            None => return,
        };

        // Pre-checks that do NOT spend the failed-claim probe budget (RFC §6.3).
        if self.policy.is_op_denied(Role::Consumer, "claim", pid) {
            self.reply_error(
                conn,
                cmd_id,
                ApiError::new(error_codes::NOT_AUTHORIZED, "claim disallowed by policy"),
            );
            return;
        }
        if !self.is_instance_focused(&caller_instance) {
            self.reply_error(
                conn,
                cmd_id,
                ApiError::new(
                    error_codes::NOT_FOCUSED,
                    "calling application instance does not hold desktop focus",
                ),
            );
            return;
        }
        if context.is_some() && !consumer_features.iter().any(|f| f == FEATURE_CONTEXT) {
            self.reply_error(
                conn,
                cmd_id,
                ApiError::new(
                    error_codes::UNSUPPORTED_FEATURE,
                    "context feature was not negotiated in hello",
                ),
            );
            return;
        }
        if let Some(ref req_min) = min_security {
            if self.policy.security_rank(req_min).is_none() {
                self.reply_error(
                    conn,
                    cmd_id,
                    ApiError::new(
                        error_codes::INVALID_ARGUMENT,
                        format!("unknown min_security level '{req_min}'"),
                    ),
                );
                return;
            }
        }

        if self.focus.as_ref().is_some_and(|f| f.failed_claims >= 1) {
            self.reply_error(
                conn,
                cmd_id,
                ApiError::new(
                    error_codes::CLAIM_UNAVAILABLE,
                    "failed-claim probe budget exhausted for this focus stay",
                ),
            );
            return;
        }

        let Some(sid) = self.find_external_capturing_session(&caller_instance) else {
            if let Some(f) = &mut self.focus {
                f.failed_claims = f.failed_claims.saturating_add(1);
            }
            self.reply_error(
                conn,
                cmd_id,
                ApiError::new(
                    error_codes::CLAIM_UNAVAILABLE,
                    "no external capturing session available to claim",
                ),
            );
            return;
        };

        let focused_min = self.focused_app_min_security();
        let eff_min = self
            .policy
            .max_security(caller_standing.as_deref(), min_security.as_deref());
        let eff_min = self
            .policy
            .max_security(eff_min.as_deref(), focused_min.as_deref());

        if let Some(ref req_min) = eff_min {
            let cap_sec = self
                .sessions
                .get(&sid)
                .unwrap()
                .capture_security_level
                .as_str();
            if !self.policy.satisfies_security(cap_sec, req_min) {
                if let Some(f) = &mut self.focus {
                    f.failed_claims = f.failed_claims.saturating_add(1);
                }
                self.reply_error(
                    conn,
                    cmd_id,
                    ApiError::new(
                        error_codes::INSUFFICIENT_SECURITY,
                        format!(
                            "active session security level '{cap_sec}' does not satisfy min_security '{req_min}'"
                        ),
                    ),
                );
                return;
            }
        }

        // Suppress active_cleared on the winning claimer (and notify any other watcher).
        self.notify_active_cleared(&sid, Some(conn));

        let s = self.sessions.get_mut(&sid).unwrap();
        let old_owner = s.target.replace(conn.to_string()).unwrap();
        let old_pending_end = s.pending_end.take();
        s.vis_pending = None;
        s.vis_flush_at = None;
        // RFC §6.3: Clear prior live edit and replace stored context while keeping monotonic last_edit_revision.
        s.latest_live_edit = None;
        s.latest_context = context.clone();
        s.min_security = self
            .policy
            .max_security(s.min_security.as_deref(), eff_min.as_deref());

        let active_features = intersect_features(&s.capture_provider_features, &consumer_features);
        let provider_id = s.capture_provider.clone();
        let provider_name = s.capture_provider_name.clone();
        let capture_security_level = s.capture_security_level.clone();
        let status = s.status.clone();
        let latest_transcript = if consumer_features
            .iter()
            .any(|f| f == FEATURE_LIVE_TRANSCRIPT)
        {
            s.latest_transcript.clone()
        } else {
            None
        };
        let last_edit_revision =
            Self::snapshot_last_edit_revision(s.last_edit_revision, &consumer_features);

        if let Some(pe) = old_pending_end {
            self.reply_error(
                &old_owner,
                pe.consumer_cmd_id,
                ApiError::new(error_codes::INVALID_STATE, "session transferred"),
            );
        }
        // RFC §6.3: ended(transferred) MUST NOT identify the claimer.
        self.emit_consumer(
            &old_owner,
            ConsumerEvent::Ended {
                session: sid.clone(),
                code: ended_codes::TRANSFERRED.into(),
                message: None,
            },
        );

        let target_meta = if self.policy.omit_target {
            None
        } else {
            Some(app_info)
        };
        let forwarded_context = if active_features.iter().any(|f| f == FEATURE_CONTEXT) {
            context
        } else {
            None
        };

        // RFC §3.5 & §6.3: Drop undelivered prior context and live_transcript_edit BEFORE enqueuing target_updated.
        self.actions.push(CoreAction::PurgeProviderContext {
            conn: provider_id.clone(),
            session: sid.clone(),
        });
        self.emit_provider(
            &provider_id,
            ProviderEvent::TargetUpdated {
                session: sid.clone(),
                captured: true,
                target: target_meta,
                context: forwarded_context,
                features: active_features.clone(),
            },
        );

        self.reply_ok(
            conn,
            cmd_id,
            &SessionSnapshot {
                session: sid,
                provider: provider_name,
                security_level: Some(capture_security_level),
                features: active_features,
                status,
                latest_transcript,
                last_edit_revision,
            },
        );
    }

    fn consumer_context(
        &mut self,
        conn: &str,
        cmd_id: u32,
        session: String,
        context: Option<DictationContext>,
    ) {
        let Some(s) = self.sessions.get(&session) else {
            self.reply_error(
                conn,
                cmd_id,
                ApiError::new(error_codes::UNKNOWN_SESSION, "unknown session"),
            );
            return;
        };
        if s.target.as_deref() != Some(conn) {
            self.reply_error(
                conn,
                cmd_id,
                ApiError::new(error_codes::UNKNOWN_SESSION, "session not owned by caller"),
            );
            return;
        }
        if !self.peer_has_feature(conn, FEATURE_CONTEXT) {
            self.reply_error(
                conn,
                cmd_id,
                ApiError::new(
                    error_codes::UNSUPPORTED_FEATURE,
                    "context feature was not negotiated in hello",
                ),
            );
            return;
        }
        if !matches!(
            s.phase,
            LifecyclePhase::Capturing | LifecyclePhase::Processing
        ) {
            self.reply_error(
                conn,
                cmd_id,
                ApiError::new(
                    error_codes::INVALID_STATE,
                    "context is only valid during Capturing or Processing",
                ),
            );
            return;
        }

        let s = self.sessions.get_mut(&session).unwrap();
        // RFC §5.1 & §5.4.6: Store latest_context even if capture_provider did not negotiate "context".
        s.latest_context = context.clone();
        let active_stage = s.active_stage.clone();
        let forward = s
            .active_stage_features
            .iter()
            .any(|f| f == FEATURE_CONTEXT);

        self.reply_ok(conn, cmd_id, &EmptyOk {});
        if forward {
            if let Some(stage_id) = active_stage {
                if self.peers.contains_key(&stage_id) {
                    self.emit_provider(&stage_id, ProviderEvent::Context { session, context });
                }
            }
        }
    }

    fn consumer_live_transcript_edit(
        &mut self,
        conn: &str,
        cmd_id: u32,
        session: String,
        edit: LiveTranscriptEdit,
    ) {
        let Some(s) = self.sessions.get(&session) else {
            self.reply_error(
                conn,
                cmd_id,
                ApiError::new(error_codes::UNKNOWN_SESSION, "unknown session"),
            );
            return;
        };
        if s.target.as_deref() != Some(conn) {
            self.reply_error(
                conn,
                cmd_id,
                ApiError::new(error_codes::UNKNOWN_SESSION, "session not owned by caller"),
            );
            return;
        }
        if !self.peer_has_feature(conn, FEATURE_LIVE_TRANSCRIPT_EDIT) {
            self.reply_error(
                conn,
                cmd_id,
                ApiError::new(
                    error_codes::UNSUPPORTED_FEATURE,
                    "live_transcript_edit feature was not negotiated in hello",
                ),
            );
            return;
        }
        if !matches!(
            s.phase,
            LifecyclePhase::Capturing | LifecyclePhase::Processing
        ) {
            self.reply_error(
                conn,
                cmd_id,
                ApiError::new(
                    error_codes::INVALID_STATE,
                    "live_transcript_edit is only valid during Capturing or Processing",
                ),
            );
            return;
        }
        if edit.edit_revision <= s.last_edit_revision {
            self.reply_error(
                conn,
                cmd_id,
                ApiError::new(
                    error_codes::INVALID_ARGUMENT,
                    "edit_revision must strictly increase per session",
                ),
            );
            return;
        }
        if edit.base_revision > s.last_revision {
            self.reply_error(
                conn,
                cmd_id,
                ApiError::new(
                    error_codes::INVALID_ARGUMENT,
                    "base_revision cannot exceed session last_revision",
                ),
            );
            return;
        }

        let s = self.sessions.get_mut(&session).unwrap();
        s.last_edit_revision = edit.edit_revision;
        s.latest_live_edit = Some(edit.clone());
        let active_stage = s.active_stage.clone();
        let forward = s
            .active_stage_features
            .iter()
            .any(|f| f == FEATURE_LIVE_TRANSCRIPT_EDIT);

        // RFC §6.4: Do NOT reset Provider liveness timers.
        self.reply_ok(conn, cmd_id, &EmptyOk {});
        if forward {
            if let Some(stage_id) = active_stage {
                if self.peers.contains_key(&stage_id) {
                    self.emit_provider(
                        &stage_id,
                        ProviderEvent::LiveTranscriptEdit { session, edit },
                    );
                }
            }
        }
    }

    fn consumer_end(&mut self, conn: &str, cmd_id: u32, session: String, now: Instant) {
        let Some(s) = self.sessions.get(&session) else {
            self.reply_error(
                conn,
                cmd_id,
                ApiError::new(error_codes::UNKNOWN_SESSION, "unknown session"),
            );
            return;
        };
        if s.target.as_deref() != Some(conn) {
            self.reply_error(
                conn,
                cmd_id,
                ApiError::new(error_codes::UNKNOWN_SESSION, "session not owned by caller"),
            );
            return;
        }

        let consumer_has = self.peer_has_feature(conn, FEATURE_END_INTENT);
        let provider_has = s
            .capture_provider_features
            .iter()
            .any(|f| f == FEATURE_END_INTENT);
        if !consumer_has || !provider_has {
            self.reply_error(
                conn,
                cmd_id,
                ApiError::new(
                    error_codes::UNSUPPORTED_FEATURE,
                    "end_intent is not in active session features",
                ),
            );
            return;
        }

        if s.phase != LifecyclePhase::Capturing || s.pending_end.is_some() {
            self.reply_error(
                conn,
                cmd_id,
                ApiError::new(
                    error_codes::INVALID_STATE,
                    "end requires Capturing phase with no pending end request",
                ),
            );
            return;
        }

        // RFC §1.2 & §6.4: Local policy may directly reject Consumer end without forwarding.
        if self.policy.policy_reject_end {
            self.reply_ok(
                conn,
                cmd_id,
                &EndReply {
                    accepted: false,
                    code: Some(end_reject_codes::POLICY.into()),
                    message: Some("end rejected by broker policy".into()),
                },
            );
            return;
        }

        let s = self.sessions.get_mut(&session).unwrap();
        s.last_request_id += 1;
        let request_id = s.last_request_id;
        s.pending_end = Some(PendingEnd {
            consumer_cmd_id: cmd_id,
            request_id,
            deadline: now + END_INTENT_TIMEOUT,
        });
        let provider_id = s.capture_provider.clone();

        self.emit_provider(
            &provider_id,
            ProviderEvent::EndRequested {
                session,
                request_id,
            },
        );
    }

    fn consumer_ack(
        &mut self,
        conn: &str,
        cmd_id: u32,
        session: String,
        applied: bool,
        message: Option<String>,
    ) {
        let Some(s) = self.sessions.get(&session) else {
            self.reply_error(
                conn,
                cmd_id,
                ApiError::new(error_codes::UNKNOWN_SESSION, "unknown session"),
            );
            return;
        };
        if s.target.as_deref() != Some(conn) {
            self.reply_error(
                conn,
                cmd_id,
                ApiError::new(error_codes::UNKNOWN_SESSION, "session not owned by caller"),
            );
            return;
        }
        if s.phase != LifecyclePhase::Delivering {
            self.reply_error(
                conn,
                cmd_id,
                ApiError::new(
                    error_codes::INVALID_STATE,
                    "ack is only valid in Delivering phase",
                ),
            );
            return;
        }

        let s = self.sessions.remove(&session).unwrap();
        self.reply_ok(conn, cmd_id, &EmptyOk {});
        if s.capture_provider_alive && self.peers.contains_key(&s.capture_provider) {
            self.emit_provider(
                &s.capture_provider,
                ProviderEvent::Finished {
                    session,
                    applied,
                    transcript: None,
                    message,
                },
            );
        }
    }

    fn consumer_cancel(
        &mut self,
        conn: &str,
        cmd_id: u32,
        session: String,
        code: Option<String>,
        message: Option<String>,
    ) {
        let Some(s) = self.sessions.get(&session) else {
            self.reply_error(
                conn,
                cmd_id,
                ApiError::new(error_codes::UNKNOWN_SESSION, "unknown session"),
            );
            return;
        };
        if s.target.as_deref() != Some(conn) {
            self.reply_error(
                conn,
                cmd_id,
                ApiError::new(error_codes::UNKNOWN_SESSION, "session not owned by caller"),
            );
            return;
        }
        if !matches!(
            s.phase,
            LifecyclePhase::Capturing | LifecyclePhase::Processing
        ) {
            self.reply_error(
                conn,
                cmd_id,
                ApiError::new(
                    error_codes::INVALID_STATE,
                    "cancel is only valid during Capturing or Processing",
                ),
            );
            return;
        }

        let s = self.sessions.remove(&session).unwrap();
        self.reply_ok(conn, cmd_id, &EmptyOk {});

        if let Some(pe) = s.pending_end {
            self.reply_error(
                conn,
                pe.consumer_cmd_id,
                ApiError::new(error_codes::INVALID_STATE, "session cancelled"),
            );
        }
        if s.phase == LifecyclePhase::Capturing {
            self.notify_active_cleared(&session, None);
        }
        let ended_code = code.unwrap_or_else(|| ended_codes::USER_CANCELLED.into());
        if s.in_post_processing {
            if let Some(proc_id) = &s.active_stage {
                if self.peers.contains_key(proc_id) {
                    self.emit_provider(
                        proc_id,
                        ProviderEvent::Ended {
                            session: session.clone(),
                            code: ended_code.clone(),
                            message: message.clone(),
                        },
                    );
                }
            }
        }
        if s.capture_provider_alive && self.peers.contains_key(&s.capture_provider) {
            self.emit_provider(
                &s.capture_provider,
                ProviderEvent::Ended {
                    session,
                    code: ended_code,
                    message,
                },
            );
        }
    }

    fn handle_provider_request(
        &mut self,
        conn: &str,
        cmd_id: u32,
        req: ProviderRequest,
        now: Instant,
    ) {
        match req {
            ProviderRequest::Hello { .. } => {
                self.reply_error(
                    conn,
                    cmd_id,
                    ApiError::new(error_codes::INVALID_STATE, "hello already completed"),
                );
            }
            ProviderRequest::Begin => self.provider_begin(conn, cmd_id, now),
            ProviderRequest::StartResult {
                session,
                accepted,
                message,
            } => self.provider_start_result(conn, cmd_id, session, accepted, message, now),
            ProviderRequest::Visualization { session, frame } => {
                self.provider_visualization(conn, cmd_id, session, frame, now);
            }
            ProviderRequest::LiveTranscript {
                session,
                transcript,
            } => self.provider_live_transcript(conn, cmd_id, session, transcript, now),
            ProviderRequest::Status { session, status } => {
                self.provider_status(conn, cmd_id, session, status, now);
            }
            ProviderRequest::Heartbeat { session } => {
                self.provider_heartbeat(conn, cmd_id, session, now);
            }
            ProviderRequest::ResolveEnd {
                session,
                request_id,
                accepted,
                code,
                message,
            } => {
                self.provider_resolve_end(
                    conn, cmd_id, session, request_id, accepted, code, message, now,
                );
            }
            ProviderRequest::Complete {
                session,
                transcript,
                post_process,
            } => self.provider_complete(conn, cmd_id, session, transcript, post_process, now),
            ProviderRequest::Cancel {
                session,
                code,
                message,
            } => self.provider_cancel(conn, cmd_id, session, code, message, now),
        }
    }

    fn provider_begin(&mut self, conn: &str, cmd_id: u32, now: Instant) {
        let Some(peer) = self.peers.get(conn) else {
            return;
        };
        let pid = peer.identity.pid;
        let (provider_name, provider_role, provider_features, provider_security) =
            match peer.provider_info() {
                Some((n, r, f, s)) => (n.to_string(), r, f.to_vec(), s.to_string()),
                None => return,
            };

        if self.policy.is_op_denied(Role::Provider, "begin", pid) {
            self.reply_error(
                conn,
                cmd_id,
                ApiError::new(error_codes::NOT_AUTHORIZED, "begin disallowed by policy"),
            );
            return;
        }
        if provider_role == ProviderRole::Processor {
            self.reply_error(
                conn,
                cmd_id,
                ApiError::new(
                    error_codes::INVALID_STATE,
                    "processor providers cannot call begin",
                ),
            );
            return;
        }
        if self.sessions.len() >= self.policy.max_sessions {
            self.reply_error(
                conn,
                cmd_id,
                ApiError::new(
                    error_codes::LIMIT_EXCEEDED,
                    "concurrent session limit reached",
                ),
            );
            return;
        }
        if let Some(active) = self.sessions.values().find(|s| s.is_capturing_slot()) {
            if active.capture_provider == conn {
                self.reply_error(
                    conn,
                    cmd_id,
                    ApiError::new(
                        error_codes::INVALID_STATE,
                        "provider already owns an active starting or capturing session",
                    ),
                );
            } else {
                self.reply_error(
                    conn,
                    cmd_id,
                    ApiError::new(
                        error_codes::OTHER_DICTATION_ACTIVE,
                        "another provider owns an active starting or capturing session",
                    ),
                );
            }
            return;
        }

        // RFC §5.5 & §7.2: Proactive begin rejection and automatic security_switch.
        let focused_min = self.focused_app_min_security();
        if let Some(ref req_min) = focused_min {
            if !self.policy.satisfies_security(&provider_security, req_min) {
                self.reply_error(
                    conn,
                    cmd_id,
                    ApiError::new(
                        error_codes::INSUFFICIENT_SECURITY,
                        format!(
                            "provider security level '{}' does not satisfy focused application minimum '{}'",
                            provider_security, req_min
                        ),
                    ),
                );
                self.dispatch_security_switch(req_min, now);
                return;
            }
        }

        let session_id = self.alloc_session_id();
        self.sessions.insert(
            session_id.clone(),
            Session {
                id: session_id.clone(),
                capture_provider: conn.to_string(),
                capture_provider_alive: true,
                capture_provider_name: provider_name,
                capture_provider_features: provider_features.clone(),
                capture_security_level: provider_security,
                min_security: focused_min,
                active_stage: Some(conn.to_string()),
                active_stage_features: provider_features,
                in_post_processing: false,
                any_processor_ran: false,
                remaining_processors: VecDeque::new(),
                stage_transcript: None,
                phase: LifecyclePhase::Capturing,
                target: None,
                start_consumer_cmd_id: None,
                start_deadline: None,
                pending_offers: Vec::new(),
                offer_deadline: None,
                pending_transcript: None,
                delivery_deadline: None,
                status: SessionStatus::initial_capturing(),
                latest_transcript: None,
                last_revision: 0,
                latest_live_edit: None,
                last_edit_revision: 0,
                latest_context: None,
                pending_end: None,
                last_request_id: 0,
                last_activity: now,
                vis_last_sent: None,
                vis_pending: None,
                vis_flush_at: None,
            },
        );

        // RFC §3.5: Reply ok BEFORE emitting target_updated or offer.
        self.reply_ok(
            conn,
            cmd_id,
            &BeginReply {
                session: session_id.clone(),
            },
        );
        self.issue_initial_offers_or_uncaptured(&session_id, now);
    }

    fn issue_initial_offers_or_uncaptured(&mut self, session_id: &str, now: Instant) {
        let Some(s) = self.sessions.get(session_id) else {
            return;
        };
        let provider_id = s.capture_provider.clone();
        let provider_name = s.capture_provider_name.clone();
        let provider_features = s.capture_provider_features.clone();
        let provider_security = s.capture_security_level.clone();

        let offered: Vec<(ConnId, Vec<String>)> = match &self.focus {
            Some(focus) => self
                .consumer_order
                .iter()
                .filter_map(|cid| {
                    let peer = self.peers.get(cid)?;
                    if peer.identity.app_instance != focus.instance {
                        return None;
                    }
                    let (_, c_feats) = peer.consumer_info()?;
                    Some((
                        cid.clone(),
                        intersect_features(&provider_features, c_feats),
                    ))
                })
                .collect(),
            None => Vec::new(),
        };

        if offered.is_empty() {
            self.emit_provider(
                &provider_id,
                ProviderEvent::TargetUpdated {
                    session: session_id.to_string(),
                    captured: false,
                    target: None,
                    context: None,
                    features: Vec::new(),
                },
            );
            return;
        }

        let s = self.sessions.get_mut(session_id).unwrap();
        s.pending_offers = offered.iter().map(|(cid, _)| cid.clone()).collect();
        s.offer_deadline = Some(now + OFFER_TIMEOUT);

        for (cid, features) in offered {
            self.emit_consumer(
                &cid,
                ConsumerEvent::Offer {
                    session: session_id.to_string(),
                    provider: provider_name.clone(),
                    security_level: Some(provider_security.clone()),
                    features,
                },
            );
        }
    }

    fn provider_start_result(
        &mut self,
        conn: &str,
        cmd_id: u32,
        session: String,
        accepted: bool,
        message: Option<String>,
        now: Instant,
    ) {
        let Some(s) = self.sessions.get(&session) else {
            self.reply_error(
                conn,
                cmd_id,
                ApiError::new(error_codes::UNKNOWN_SESSION, "unknown session"),
            );
            return;
        };
        let is_capture = s.capture_provider_alive && s.capture_provider == conn;
        let is_active = s.active_stage.as_deref() == Some(conn);
        if !is_capture && !is_active {
            self.reply_error(
                conn,
                cmd_id,
                ApiError::new(error_codes::UNKNOWN_SESSION, "session owned by another provider"),
            );
            return;
        }
        if !is_capture || s.phase != LifecyclePhase::Starting {
            self.reply_error(
                conn,
                cmd_id,
                ApiError::new(
                    error_codes::INVALID_STATE,
                    "start_result is only valid for capture provider in Starting phase",
                ),
            );
            return;
        }

        self.reply_ok(conn, cmd_id, &EmptyOk {});

        if !accepted {
            let s = self.sessions.remove(&session).unwrap();
            if let (Some(target), Some(c_cmd_id)) = (s.target, s.start_consumer_cmd_id) {
                self.reply_error(
                    &target,
                    c_cmd_id,
                    ApiError::new(
                        error_codes::PROVIDER_UNAVAILABLE,
                        message.unwrap_or_else(|| "provider rejected start_session".into()),
                    ),
                );
            }
            return;
        }

        let s = self.sessions.get_mut(&session).unwrap();
        s.phase = LifecyclePhase::Capturing;
        s.start_deadline = None;
        s.last_activity = now;
        s.status = SessionStatus::initial_capturing();
        let target = s.target.clone();
        let start_cmd = s.start_consumer_cmd_id.take();
        let provider_name = s.capture_provider_name.clone();
        let provider_features = s.capture_provider_features.clone();
        let capture_security_level = s.capture_security_level.clone();
        let existing_min = s.min_security.clone();
        let status = s.status.clone();
        let last_edit_rev = s.last_edit_revision;

        if let (Some(target), Some(c_cmd_id)) = (target, start_cmd) {
            let consumer_features = self
                .peers
                .get(&target)
                .and_then(Peer::consumer_info)
                .map(|(_, f)| f.to_vec())
                .unwrap_or_default();
            let active_features = intersect_features(&provider_features, &consumer_features);
            let last_edit_revision =
                Self::snapshot_last_edit_revision(last_edit_rev, &consumer_features);
            self.reply_ok(
                &target,
                c_cmd_id,
                &SessionSnapshot {
                    session,
                    provider: provider_name,
                    security_level: Some(capture_security_level),
                    features: active_features,
                    status,
                    latest_transcript: None,
                    last_edit_revision,
                },
            );
        } else {
            // Broker-triggered or security_switch start_session(captured: false) ->
            // enforce session.min_security and focused app security floor before offering (RFC §5.5, §7.2).
            let focused_min = self.focused_app_min_security();
            let required_min = self
                .policy
                .max_security(existing_min.as_deref(), focused_min.as_deref());
            if let Some(ref req) = required_min {
                if !self.policy.satisfies_security(&capture_security_level, req) {
                    self.sessions.remove(&session);
                    self.emit_provider(
                        conn,
                        ProviderEvent::Ended {
                            session,
                            code: ended_codes::INSUFFICIENT_SECURITY.into(),
                            message: Some(
                                "focused application requires higher provider security".into(),
                            ),
                        },
                    );
                    self.dispatch_security_switch(req, now);
                    return;
                }
            }
            if let Some(s) = self.sessions.get_mut(&session) {
                s.min_security = required_min;
            }
            self.issue_initial_offers_or_uncaptured(&session, now);
        }
    }

    fn provider_visualization(
        &mut self,
        conn: &str,
        cmd_id: u32,
        session: String,
        frame: VisualizationFrame,
        now: Instant,
    ) {
        let Some(s) = self.sessions.get(&session) else {
            self.reply_error(
                conn,
                cmd_id,
                ApiError::new(error_codes::UNKNOWN_SESSION, "unknown session"),
            );
            return;
        };
        let is_capture = s.capture_provider_alive && s.capture_provider == conn;
        let is_active = s.active_stage.as_deref() == Some(conn);
        if !is_capture && !is_active {
            self.reply_error(
                conn,
                cmd_id,
                ApiError::new(error_codes::UNKNOWN_SESSION, "session owned by another provider"),
            );
            return;
        }
        let is_processor = self
            .peers
            .get(conn)
            .and_then(Peer::provider_role)
            == Some(ProviderRole::Processor);
        if is_processor || s.in_post_processing {
            self.reply_error(
                conn,
                cmd_id,
                ApiError::new(
                    error_codes::INVALID_STATE,
                    "visualization is capture-only and invalid during post-processing",
                ),
            );
            return;
        }
        if !self.peer_has_feature(conn, FEATURE_VISUALIZATION) {
            self.reply_error(
                conn,
                cmd_id,
                ApiError::new(
                    error_codes::UNSUPPORTED_FEATURE,
                    "visualization feature was not negotiated in hello",
                ),
            );
            return;
        }
        if s.phase != LifecyclePhase::Capturing {
            self.reply_error(
                conn,
                cmd_id,
                ApiError::new(
                    error_codes::INVALID_STATE,
                    "visualization is only valid during Capturing",
                ),
            );
            return;
        }

        let s = self.sessions.get_mut(&session).unwrap();
        s.last_activity = now;
        let cleared_stall = if s.status.stalled {
            s.status.stalled = false;
            Some(s.status.clone())
        } else {
            None
        };
        let target = s.target.clone();
        let target_has_vis = target
            .as_deref()
            .is_some_and(|t| self.peer_has_feature(t, FEATURE_VISUALIZATION));

        let emit_now = if target_has_vis {
            let s = self.sessions.get_mut(&session).unwrap();
            match s.vis_last_sent {
                Some(last) if now.saturating_duration_since(last) < MIN_VIS_INTERVAL => {
                    s.vis_pending = Some(frame);
                    s.vis_flush_at = Some(last + MIN_VIS_INTERVAL);
                    None
                }
                _ => {
                    s.vis_last_sent = Some(now);
                    s.vis_pending = None;
                    s.vis_flush_at = None;
                    Some(frame)
                }
            }
        } else {
            None
        };

        self.reply_ok(conn, cmd_id, &EmptyOk {});

        if let Some(target) = target {
            if let Some(status) = cleared_stall {
                self.emit_consumer(
                    &target,
                    ConsumerEvent::Status {
                        session: session.clone(),
                        status,
                    },
                );
            }
            if let Some(frame) = emit_now {
                self.emit_consumer(&target, ConsumerEvent::Visualization { session, frame });
            }
        }
    }

    fn provider_live_transcript(
        &mut self,
        conn: &str,
        cmd_id: u32,
        session: String,
        transcript: LiveTranscript,
        now: Instant,
    ) {
        let Some(s) = self.sessions.get(&session) else {
            self.reply_error(
                conn,
                cmd_id,
                ApiError::new(error_codes::UNKNOWN_SESSION, "unknown session"),
            );
            return;
        };
        let is_capture = s.capture_provider_alive && s.capture_provider == conn;
        let is_active = s.active_stage.as_deref() == Some(conn);
        if !is_capture && !is_active {
            self.reply_error(
                conn,
                cmd_id,
                ApiError::new(error_codes::UNKNOWN_SESSION, "session owned by another provider"),
            );
            return;
        }
        if !is_active {
            self.reply_error(
                conn,
                cmd_id,
                ApiError::new(
                    error_codes::INVALID_STATE,
                    "caller is not the active stage for this session",
                ),
            );
            return;
        }
        if !self.peer_has_feature(conn, FEATURE_LIVE_TRANSCRIPT) {
            self.reply_error(
                conn,
                cmd_id,
                ApiError::new(
                    error_codes::UNSUPPORTED_FEATURE,
                    "live_transcript feature was not negotiated in hello",
                ),
            );
            return;
        }
        if !matches!(
            s.phase,
            LifecyclePhase::Capturing | LifecyclePhase::Processing
        ) {
            self.reply_error(
                conn,
                cmd_id,
                ApiError::new(
                    error_codes::INVALID_STATE,
                    "live_transcript is only valid during Capturing or Processing",
                ),
            );
            return;
        }
        if transcript.revision <= s.last_revision {
            self.reply_error(
                conn,
                cmd_id,
                ApiError::new(
                    error_codes::INVALID_ARGUMENT,
                    "live_transcript revision must strictly increase",
                ),
            );
            return;
        }
        if transcript
            .acked_edit_revision
            .is_some_and(|r| r > s.last_edit_revision)
        {
            self.reply_error(
                conn,
                cmd_id,
                ApiError::new(
                    error_codes::INVALID_ARGUMENT,
                    "acked_edit_revision cannot exceed session last_edit_revision",
                ),
            );
            return;
        }

        let s = self.sessions.get_mut(&session).unwrap();
        s.last_activity = now;
        let cleared_stall = if s.status.stalled {
            s.status.stalled = false;
            Some(s.status.clone())
        } else {
            None
        };
        s.last_revision = transcript.revision;
        s.latest_transcript = Some(transcript.clone());
        let target = s.target.clone();

        self.reply_ok(conn, cmd_id, &EmptyOk {});

        if let Some(target) = target {
            if let Some(status) = cleared_stall {
                self.emit_consumer(
                    &target,
                    ConsumerEvent::Status {
                        session: session.clone(),
                        status,
                    },
                );
            }
            if self.peer_has_feature(&target, FEATURE_LIVE_TRANSCRIPT) {
                self.emit_consumer(
                    &target,
                    ConsumerEvent::LiveTranscript {
                        session,
                        transcript,
                    },
                );
            }
        }
    }

    fn provider_status(
        &mut self,
        conn: &str,
        cmd_id: u32,
        session: String,
        status: dictation_protocol::ProviderStatus,
        now: Instant,
    ) {
        let Some(s) = self.sessions.get(&session) else {
            self.reply_error(
                conn,
                cmd_id,
                ApiError::new(error_codes::UNKNOWN_SESSION, "unknown session"),
            );
            return;
        };
        let is_capture = s.capture_provider_alive && s.capture_provider == conn;
        let is_active = s.active_stage.as_deref() == Some(conn);
        if !is_capture && !is_active {
            self.reply_error(
                conn,
                cmd_id,
                ApiError::new(error_codes::UNKNOWN_SESSION, "session owned by another provider"),
            );
            return;
        }
        if !is_active {
            self.reply_error(
                conn,
                cmd_id,
                ApiError::new(
                    error_codes::INVALID_STATE,
                    "caller is not the active stage for this session",
                ),
            );
            return;
        }
        if !matches!(
            s.phase,
            LifecyclePhase::Capturing | LifecyclePhase::Processing
        ) {
            self.reply_error(
                conn,
                cmd_id,
                ApiError::new(
                    error_codes::INVALID_STATE,
                    "status is only valid during Capturing or Processing",
                ),
            );
            return;
        }
        if s.phase == LifecyclePhase::Processing && status.phase == SessionPhase::Capturing {
            self.reply_error(
                conn,
                cmd_id,
                ApiError::new(
                    error_codes::INVALID_ARGUMENT,
                    "status.phase cannot transition backward from processing to capturing",
                ),
            );
            return;
        }

        let s = self.sessions.get_mut(&session).unwrap();
        let leaving_capturing =
            s.phase == LifecyclePhase::Capturing && status.phase == SessionPhase::Processing;
        if leaving_capturing {
            s.phase = LifecyclePhase::Processing;
            s.vis_pending = None;
            s.vis_flush_at = None;
        }
        s.last_activity = now;
        s.status = SessionStatus::from_provider(status, false);
        let new_status = s.status.clone();
        let target = s.target.clone();
        let auto_end = if leaving_capturing {
            s.pending_end.take()
        } else {
            None
        };

        self.reply_ok(conn, cmd_id, &EmptyOk {});

        if leaving_capturing {
            if let (Some(target_ref), Some(pe)) = (&target, auto_end) {
                // RFC §6.4: auto-accept reply MUST precede forwarded status event.
                self.reply_ok(
                    target_ref,
                    pe.consumer_cmd_id,
                    &EndReply {
                        accepted: true,
                        code: None,
                        message: None,
                    },
                );
            }
            self.notify_active_cleared(&session, None);
        }

        if let Some(target) = target {
            self.emit_consumer(
                &target,
                ConsumerEvent::Status {
                    session,
                    status: new_status,
                },
            );
        }
    }

    fn provider_heartbeat(&mut self, conn: &str, cmd_id: u32, session: String, now: Instant) {
        let Some(s) = self.sessions.get(&session) else {
            self.reply_error(
                conn,
                cmd_id,
                ApiError::new(error_codes::UNKNOWN_SESSION, "unknown session"),
            );
            return;
        };
        let is_capture = s.capture_provider_alive && s.capture_provider == conn;
        let is_active = s.active_stage.as_deref() == Some(conn);
        if !is_capture && !is_active {
            self.reply_error(
                conn,
                cmd_id,
                ApiError::new(error_codes::UNKNOWN_SESSION, "session owned by another provider"),
            );
            return;
        }
        if !is_active {
            self.reply_error(
                conn,
                cmd_id,
                ApiError::new(
                    error_codes::INVALID_STATE,
                    "caller is not the active stage for this session",
                ),
            );
            return;
        }
        if !matches!(
            s.phase,
            LifecyclePhase::Capturing | LifecyclePhase::Processing
        ) {
            self.reply_error(
                conn,
                cmd_id,
                ApiError::new(
                    error_codes::INVALID_STATE,
                    "heartbeat is only valid during Capturing or Processing",
                ),
            );
            return;
        }

        let s = self.sessions.get_mut(&session).unwrap();
        s.last_activity = now;
        let cleared_stall = if s.status.stalled {
            s.status.stalled = false;
            Some(s.status.clone())
        } else {
            None
        };
        let target = s.target.clone();

        self.reply_ok(conn, cmd_id, &EmptyOk {});

        if let (Some(target), Some(status)) = (target, cleared_stall) {
            self.emit_consumer(&target, ConsumerEvent::Status { session, status });
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn provider_resolve_end(
        &mut self,
        conn: &str,
        cmd_id: u32,
        session: String,
        request_id: u64,
        accepted: bool,
        code: Option<String>,
        message: Option<String>,
        now: Instant,
    ) {
        let Some(s) = self.sessions.get(&session) else {
            self.reply_error(
                conn,
                cmd_id,
                ApiError::new(error_codes::UNKNOWN_SESSION, "unknown session"),
            );
            return;
        };
        let is_capture = s.capture_provider_alive && s.capture_provider == conn;
        let is_active = s.active_stage.as_deref() == Some(conn);
        if !is_capture && !is_active {
            self.reply_error(
                conn,
                cmd_id,
                ApiError::new(error_codes::UNKNOWN_SESSION, "session owned by another provider"),
            );
            return;
        }
        let is_processor = self
            .peers
            .get(conn)
            .and_then(Peer::provider_role)
            == Some(ProviderRole::Processor);
        if is_processor || s.in_post_processing {
            self.reply_error(
                conn,
                cmd_id,
                ApiError::new(
                    error_codes::INVALID_STATE,
                    "resolve_end is capture-only and invalid during post-processing",
                ),
            );
            return;
        }

        // RFC §7.4: In Starting, fail invalid_state BEFORE checking request_id.
        if s.phase == LifecyclePhase::Starting {
            self.reply_error(
                conn,
                cmd_id,
                ApiError::new(
                    error_codes::INVALID_STATE,
                    "resolve_end is invalid in Starting phase",
                ),
            );
            return;
        }

        // RFC §7.4: Unissued request_id > last_request_id fails invalid_argument.
        if request_id > s.last_request_id {
            self.reply_error(
                conn,
                cmd_id,
                ApiError::new(
                    error_codes::INVALID_ARGUMENT,
                    "request_id was never issued for this session",
                ),
            );
            return;
        }

        let matches_pending = s
            .pending_end
            .as_ref()
            .is_some_and(|pe| pe.request_id == request_id);

        if !matches_pending {
            // Stale request_id <= last_request_id (RFC §7.4).
            if s.phase == LifecyclePhase::Capturing && accepted {
                self.reply_error(
                    conn,
                    cmd_id,
                    ApiError::new(
                        error_codes::INVALID_STATE,
                        "stale resolve_end(accepted: true) rejected while still Capturing",
                    ),
                );
                return;
            }
            // Valid stale no-op: accepted: false in Capturing, or any stale resolve_end in Processing/Delivering.
            let cleared_stall = {
                let s = self.sessions.get_mut(&session).unwrap();
                if s.watchdog_armed() {
                    s.last_activity = now;
                    if s.status.stalled {
                        s.status.stalled = false;
                        s.target.clone().map(|t| (t, s.status.clone()))
                    } else {
                        None
                    }
                } else {
                    None
                }
            };
            self.reply_ok(conn, cmd_id, &EmptyOk {});
            if let Some((target, status)) = cleared_stall {
                self.emit_consumer(&target, ConsumerEvent::Status { session, status });
            }
            return;
        }

        // Active pending_end resolution (RFC §6.4 & §7.4).
        let s = self.sessions.get_mut(&session).unwrap();
        let pe = s.pending_end.take().unwrap();
        s.last_activity = now;
        let was_stalled = s.status.stalled;
        s.status.stalled = false;
        if accepted {
            s.phase = LifecyclePhase::Processing;
            s.status.phase = SessionPhase::Processing;
            s.vis_pending = None;
            s.vis_flush_at = None;
        }
        let status_after = s.status.clone();
        let target = s.target.clone();

        self.reply_ok(conn, cmd_id, &EmptyOk {});

        if let Some(target) = target {
            // RFC §5.4.3 & §6.4: Emit status(stalled: false) BEFORE EndReply ONLY when stalled was true.
            if was_stalled {
                self.emit_consumer(
                    &target,
                    ConsumerEvent::Status {
                        session: session.clone(),
                        status: status_after,
                    },
                );
            }
            if accepted {
                self.reply_ok(
                    &target,
                    pe.consumer_cmd_id,
                    &EndReply {
                        accepted: true,
                        code: None,
                        message: None,
                    },
                );
            } else {
                self.reply_ok(
                    &target,
                    pe.consumer_cmd_id,
                    &EndReply {
                        accepted: false,
                        code,
                        message,
                    },
                );
            }
        }

        if accepted {
            self.notify_active_cleared(&session, None);
        }
    }

    fn provider_complete(
        &mut self,
        conn: &str,
        cmd_id: u32,
        session: String,
        transcript: Transcript,
        post_process: Option<bool>,
        now: Instant,
    ) {
        let Some(s) = self.sessions.get(&session) else {
            self.reply_error(
                conn,
                cmd_id,
                ApiError::new(error_codes::UNKNOWN_SESSION, "unknown session"),
            );
            return;
        };
        let is_capture = s.capture_provider_alive && s.capture_provider == conn;
        let is_active = s.active_stage.as_deref() == Some(conn);
        if !is_capture && !is_active {
            self.reply_error(
                conn,
                cmd_id,
                ApiError::new(error_codes::UNKNOWN_SESSION, "session owned by another provider"),
            );
            return;
        }
        if !is_active {
            self.reply_error(
                conn,
                cmd_id,
                ApiError::new(
                    error_codes::INVALID_STATE,
                    "caller is not the active stage for this session",
                ),
            );
            return;
        }
        if !matches!(
            s.phase,
            LifecyclePhase::Capturing | LifecyclePhase::Processing
        ) {
            self.reply_error(
                conn,
                cmd_id,
                ApiError::new(
                    error_codes::INVALID_STATE,
                    "complete is only valid during Capturing or Processing",
                ),
            );
            return;
        }
        if transcript
            .acked_edit_revision
            .is_some_and(|r| r > s.last_edit_revision)
        {
            self.reply_error(
                conn,
                cmd_id,
                ApiError::new(
                    error_codes::INVALID_ARGUMENT,
                    "acked_edit_revision cannot exceed session last_edit_revision",
                ),
            );
            return;
        }

        let (was_capturing, in_post_processing, auto_end, target) = {
            let s = self.sessions.get_mut(&session).unwrap();
            let was_capturing = s.phase == LifecyclePhase::Capturing;
            let in_post = s.in_post_processing;
            let auto_end = s.pending_end.take();
            s.vis_pending = None;
            s.vis_flush_at = None;
            s.status.stalled = false;
            s.status.phase = SessionPhase::Processing;
            (was_capturing, in_post, auto_end, s.target.clone())
        };

        // RFC §3.5: Reply ok to caller BEFORE any resulting events on caller's connection.
        self.reply_ok(conn, cmd_id, &EmptyOk {});

        if let (Some(target_ref), Some(pe)) = (&target, auto_end) {
            // RFC §6.4: auto-accept reply MUST precede any subsequent status or transcript event.
            self.reply_ok(
                target_ref,
                pe.consumer_cmd_id,
                &EndReply {
                    accepted: true,
                    code: None,
                    message: None,
                },
            );
        }
        if was_capturing {
            self.notify_active_cleared(&session, None);
        }

        // RFC §7.4 & §5.5: Populate security-gated processor chain on capture completion unless
        // post_process == false or empty submit-only transcript.
        if !in_post_processing && post_process != Some(false) && !transcript.text.is_empty() {
            let session_min = self
                .sessions
                .get(&session)
                .and_then(|s| s.min_security.clone());
            let processors = self.connected_processors(session_min.as_deref());
            if let Some(s) = self.sessions.get_mut(&session) {
                s.remaining_processors = processors;
            }
        }

        self.advance_pipeline(&session, transcript, now);
    }

    /// Dispatch `transcript` to the next live qualifying `"processor"` stage in `remaining_processors`,
    /// or perform final delivery / uncaptured completion when no more processors remain (RFC §5.5, §7.4, §7.5).
    fn advance_pipeline(&mut self, session_id: &str, transcript: Transcript, now: Instant) {
        let session_min = self
            .sessions
            .get(session_id)
            .and_then(|s| s.min_security.clone());
        let next_proc = loop {
            let candidate = self
                .sessions
                .get_mut(session_id)
                .and_then(|s| s.remaining_processors.pop_front());
            let Some(proc_id) = candidate else {
                break None;
            };
            if let Some((_, ProviderRole::Processor, feats, sec_level)) =
                self.peers.get(&proc_id).and_then(Peer::provider_info)
            {
                let allowed = session_min
                    .as_deref()
                    .is_none_or(|req| self.policy.satisfies_security(sec_level, req));
                if allowed {
                    break Some((proc_id, feats.to_vec()));
                }
            }
        };

        if let Some((proc_id, proc_peer_features)) = next_proc {
            let formatting_status = SessionStatus {
                phase: SessionPhase::Processing,
                state: status_states::OK.into(),
                stalled: false,
                code: Some(status_codes::FORMATTING.into()),
                retry_after_ms: None,
                message: None,
            };

            let (target, last_revision, latest_context, latest_live_edit) = {
                let s = self.sessions.get_mut(session_id).unwrap();
                s.phase = LifecyclePhase::Processing;
                s.in_post_processing = true;
                s.any_processor_ran = true;
                s.active_stage = Some(proc_id.clone());
                s.active_stage_features = proc_peer_features.clone();
                s.stage_transcript = Some(transcript.clone());
                s.last_activity = now;
                s.vis_pending = None;
                s.vis_flush_at = None;
                s.status = formatting_status.clone();
                (
                    s.target.clone(),
                    s.last_revision,
                    s.latest_context.clone(),
                    s.latest_live_edit.clone(),
                )
            };

            if let Some(target_conn) = &target {
                self.emit_consumer(
                    target_conn,
                    ConsumerEvent::Status {
                        session: session_id.to_string(),
                        status: formatting_status,
                    },
                );
            }

            let (captured, target_meta, context_for_proc, edit_for_proc, proc_features) =
                if let Some(target_conn) = &target {
                    let (app_info, consumer_features) = self
                        .peers
                        .get(target_conn)
                        .and_then(Peer::consumer_info)
                        .map(|(a, f)| (Some(a.clone()), f.to_vec()))
                        .unwrap_or((None, Vec::new()));
                    let feats =
                        Self::processor_active_features(&proc_peer_features, &consumer_features);
                    let target_meta = if self.policy.omit_target {
                        None
                    } else {
                        app_info
                    };
                    let ctx = if feats.iter().any(|f| f == FEATURE_CONTEXT) {
                        latest_context
                    } else {
                        None
                    };
                    let edit = if feats.iter().any(|f| f == FEATURE_LIVE_TRANSCRIPT_EDIT) {
                        latest_live_edit
                    } else {
                        None
                    };
                    (true, target_meta, ctx, edit, feats)
                } else {
                    (false, None, None, None, Vec::new())
                };

            self.emit_provider(
                &proc_id,
                ProviderEvent::ProcessSession {
                    session: session_id.to_string(),
                    transcript,
                    last_revision,
                    captured,
                    target: target_meta,
                    context: context_for_proc,
                    latest_edit: edit_for_proc,
                    features: proc_features,
                },
            );
            return;
        }

        let (target, has_offers) = {
            let s = self.sessions.get(session_id).unwrap();
            (s.target.clone(), !s.pending_offers.is_empty())
        };

        if let Some(target_conn) = target {
            let s = self.sessions.get_mut(session_id).unwrap();
            s.phase = LifecyclePhase::Delivering;
            s.in_post_processing = false;
            s.active_stage = None;
            s.active_stage_features.clear();
            s.stage_transcript = None;
            s.status.stalled = false;
            s.status.phase = SessionPhase::Processing;
            s.delivery_deadline = Some(now + DELIVERY_TIMEOUT);
            self.emit_consumer(
                &target_conn,
                ConsumerEvent::Transcript {
                    session: session_id.to_string(),
                    transcript,
                },
            );
        } else if has_offers {
            let s = self.sessions.get_mut(session_id).unwrap();
            s.phase = LifecyclePhase::Delivering;
            s.in_post_processing = false;
            s.active_stage = None;
            s.active_stage_features.clear();
            s.stage_transcript = None;
            s.status.stalled = false;
            s.status.phase = SessionPhase::Processing;
            s.pending_transcript = Some(transcript);
        } else {
            let s = self.sessions.remove(session_id).unwrap();
            if s.capture_provider_alive && self.peers.contains_key(&s.capture_provider) {
                self.emit_provider(
                    &s.capture_provider,
                    ProviderEvent::Finished {
                        session: session_id.to_string(),
                        applied: false,
                        transcript: if s.any_processor_ran {
                            Some(transcript)
                        } else {
                            None
                        },
                        message: None,
                    },
                );
            }
        }
    }

    fn provider_cancel(
        &mut self,
        conn: &str,
        cmd_id: u32,
        session: String,
        code: Option<String>,
        message: Option<String>,
        now: Instant,
    ) {
        let Some(s) = self.sessions.get(&session) else {
            self.reply_error(
                conn,
                cmd_id,
                ApiError::new(error_codes::UNKNOWN_SESSION, "unknown session"),
            );
            return;
        };
        let is_capture = s.capture_provider_alive && s.capture_provider == conn;
        let is_active = s.active_stage.as_deref() == Some(conn);
        if !is_capture && !is_active {
            self.reply_error(
                conn,
                cmd_id,
                ApiError::new(error_codes::UNKNOWN_SESSION, "session owned by another provider"),
            );
            return;
        }
        if !is_active {
            self.reply_error(
                conn,
                cmd_id,
                ApiError::new(
                    error_codes::INVALID_STATE,
                    "caller is not the active stage for this session",
                ),
            );
            return;
        }
        if !matches!(
            s.phase,
            LifecyclePhase::Capturing | LifecyclePhase::Processing
        ) {
            self.reply_error(
                conn,
                cmd_id,
                ApiError::new(
                    error_codes::INVALID_STATE,
                    "cancel is only valid during Capturing or Processing",
                ),
            );
            return;
        }

        let ended_code = code.unwrap_or_else(|| ended_codes::USER_CANCELLED.into());
        if s.in_post_processing {
            let is_semantic_abort = matches!(
                ended_code.as_str(),
                ended_codes::USER_CANCELLED | ended_codes::NO_SPEECH
            );
            self.reply_ok(conn, cmd_id, &EmptyOk {});
            if is_semantic_abort {
                let s = self.sessions.remove(&session).unwrap();
                if let Some(target) = s.target {
                    self.emit_consumer(
                        &target,
                        ConsumerEvent::Ended {
                            session: session.clone(),
                            code: ended_code.clone(),
                            message: message.clone(),
                        },
                    );
                } else {
                    for offered in s.pending_offers {
                        self.emit_consumer(
                            &offered,
                            ConsumerEvent::Ended {
                                session: session.clone(),
                                code: ended_code.clone(),
                                message: message.clone(),
                            },
                        );
                    }
                }
                if s.capture_provider_alive && self.peers.contains_key(&s.capture_provider) {
                    self.emit_provider(
                        &s.capture_provider,
                        ProviderEvent::Ended {
                            session,
                            code: ended_code,
                            message,
                        },
                    );
                }
            } else {
                // RFC §7.4 & §7.5: Non-semantic processor cancel falls back to stage_transcript.
                let fallback = self
                    .sessions
                    .get(&session)
                    .and_then(|s| s.stage_transcript.clone())
                    .expect("stage_transcript present in post-processing");
                self.advance_pipeline(&session, fallback, now);
            }
            return;
        }

        let s = self.sessions.remove(&session).unwrap();
        self.reply_ok(conn, cmd_id, &EmptyOk {});

        if s.phase == LifecyclePhase::Capturing {
            self.notify_active_cleared(&session, None);
        }

        if let Some(target) = s.target {
            if let Some(pe) = s.pending_end {
                self.reply_error(
                    &target,
                    pe.consumer_cmd_id,
                    ApiError::new(error_codes::INVALID_STATE, "session cancelled"),
                );
            }
            self.emit_consumer(
                &target,
                ConsumerEvent::Ended {
                    session,
                    code: ended_code,
                    message,
                },
            );
        } else {
            for offered in s.pending_offers {
                self.emit_consumer(
                    &offered,
                    ConsumerEvent::Ended {
                        session: session.clone(),
                        code: ended_code.clone(),
                        message: message.clone(),
                    },
                );
            }
        }
    }

    fn alloc_session_id(&mut self) -> String {
        self.next_session_seq += 1;
        format!("s-{}", self.next_session_seq)
    }

    fn is_instance_focused(&self, instance: &AppInstanceId) -> bool {
        self.focus.as_ref().is_some_and(|f| &f.instance == instance)
    }

    fn peer_has_feature(&self, conn: &str, feature: &str) -> bool {
        self.peers
            .get(conn)
            .is_some_and(|p| p.has_feature(feature))
    }

    /// Compute the effective minimum security level for a single authenticated Consumer peer
    /// (max of its standing `min_security` and matching `app_security` rules).
    fn consumer_effective_min_security(&self, conn: &str) -> Option<String> {
        let peer = self.peers.get(conn)?;
        let (app_info, _) = peer.consumer_info()?;
        let rule_min = self.policy.app_min_security(
            Some(&app_info.id),
            Some(peer.identity.pid),
            peer.identity.executable_path.as_deref(),
        );
        self.policy
            .max_security(peer.consumer_min_security(), rule_min.as_deref())
    }

    /// Compute the effective minimum security level for the currently focused Application Instance
    /// (RFC §5.5). Returns `None` when no application holds focus (focus isolation).
    fn focused_app_min_security(&self) -> Option<String> {
        let focus = self.focus.as_ref()?;
        let mut best: Option<String> = None;

        // (c) app_security rules matching focused PID / executable_path (for non-DDP apps as well).
        let focus_rule = self.policy.app_min_security(
            None,
            focus.pid,
            focus.executable_path.as_deref(),
        );
        best = self.policy.max_security(best.as_deref(), focus_rule.as_deref());

        // (a) standing min_security and (b) app_security rules for all authenticated Consumers in focus.instance.
        for peer in self.peers.values() {
            if peer.role != Role::Consumer || peer.identity.app_instance != focus.instance {
                continue;
            }
            let Some((app_info, _)) = peer.consumer_info() else {
                continue;
            };
            best = self
                .policy
                .max_security(best.as_deref(), peer.consumer_min_security());
            let peer_rule = self.policy.app_min_security(
                Some(&app_info.id),
                Some(peer.identity.pid),
                peer.identity.executable_path.as_deref(),
            );
            best = self.policy.max_security(best.as_deref(), peer_rule.as_deref());
        }

        best
    }

    /// Automatically initiate an uncaptured replacement session on a qualifying `"capture"`
    /// Provider (`start_session(captured: false, features: [], reason: "security_switch")`, RFC §5.5).
    fn dispatch_security_switch(&mut self, min_security: &str, now: Instant) {
        if self.sessions.len() >= self.policy.max_sessions {
            return;
        }
        if self.sessions.values().any(Session::is_capturing_slot) {
            return;
        }
        let Ok((provider_id, provider_name, provider_features, provider_security)) =
            self.select_capture_provider(Some(min_security))
        else {
            return;
        };

        let session_id = self.alloc_session_id();
        self.sessions.insert(
            session_id.clone(),
            Session {
                id: session_id.clone(),
                capture_provider: provider_id.clone(),
                capture_provider_alive: true,
                capture_provider_name: provider_name,
                capture_provider_features: provider_features.clone(),
                capture_security_level: provider_security,
                min_security: Some(min_security.to_string()),
                active_stage: Some(provider_id.clone()),
                active_stage_features: provider_features,
                in_post_processing: false,
                any_processor_ran: false,
                remaining_processors: VecDeque::new(),
                stage_transcript: None,
                phase: LifecyclePhase::Starting,
                target: None,
                start_consumer_cmd_id: None,
                start_deadline: Some(now + START_TIMEOUT),
                pending_offers: Vec::new(),
                offer_deadline: None,
                pending_transcript: None,
                delivery_deadline: None,
                status: SessionStatus::initial_capturing(),
                latest_transcript: None,
                last_revision: 0,
                latest_live_edit: None,
                last_edit_revision: 0,
                latest_context: None,
                pending_end: None,
                last_request_id: 0,
                last_activity: now,
                vis_last_sent: None,
                vis_pending: None,
                vis_flush_at: None,
            },
        );

        self.emit_provider(
            &provider_id,
            ProviderEvent::StartSession {
                session: session_id,
                captured: false,
                target: None,
                context: None,
                features: Vec::new(),
                reason: Some(start_reasons::SECURITY_SWITCH.into()),
            },
        );
    }

    fn select_capture_provider(
        &self,
        min_security: Option<&str>,
    ) -> Result<(ConnId, String, Vec<String>, String), ApiError> {
        let mut any_capture = false;
        for pid in &self.provider_order {
            let Some(peer) = self.peers.get(pid) else {
                continue;
            };
            let Some((name, role, feats, sec_level)) = peer.provider_info() else {
                continue;
            };
            if role != ProviderRole::Capture {
                continue;
            }
            any_capture = true;
            let allowed = min_security
                .is_none_or(|req| self.policy.satisfies_security(sec_level, req));
            if allowed {
                return Ok((
                    pid.clone(),
                    name.to_string(),
                    feats.to_vec(),
                    sec_level.to_string(),
                ));
            }
        }
        if !any_capture {
            Err(ApiError::new(
                error_codes::PROVIDER_UNAVAILABLE,
                "no capture provider connected",
            ))
        } else {
            Err(ApiError::new(
                error_codes::INSUFFICIENT_SECURITY,
                "no connected capture provider satisfies min_security",
            ))
        }
    }

    fn connected_processors(&self, min_security: Option<&str>) -> VecDeque<ConnId> {
        self.provider_order
            .iter()
            .filter(|pid| {
                self.peers
                    .get(pid.as_str())
                    .and_then(Peer::provider_info)
                    .is_some_and(|(_, role, _, sec_level)| {
                        role == ProviderRole::Processor
                            && min_security
                                .is_none_or(|req| self.policy.satisfies_security(sec_level, req))
                    })
            })
            .cloned()
            .collect()
    }

    fn processor_active_features(
        proc_features: &[String],
        consumer_features: &[String],
    ) -> Vec<String> {
        intersect_features(proc_features, consumer_features)
            .into_iter()
            .filter(|f| PROCESSING_FEATURES.contains(&f.as_str()))
            .collect()
    }

    fn snapshot_last_edit_revision(
        last_edit_revision: u64,
        consumer_features: &[String],
    ) -> Option<u64> {
        if last_edit_revision > 0
            || consumer_features
                .iter()
                .any(|f| f == FEATURE_LIVE_TRANSCRIPT_EDIT)
        {
            Some(last_edit_revision)
        } else {
            None
        }
    }

    /// Find the unique external capturing session for `caller_instance` (RFC §6.3):
    /// `phase == Capturing`, `target != null`, `pending_offers` empty, and `target` outside
    /// `caller_instance`.
    fn find_external_capturing_session(&self, caller_instance: &AppInstanceId) -> Option<String> {
        self.sessions.values().find_map(|s| {
            if s.phase != LifecyclePhase::Capturing || !s.pending_offers.is_empty() {
                return None;
            }
            let owner = s.target.as_deref()?;
            let owner_peer = self.peers.get(owner)?;
            if &owner_peer.identity.app_instance == caller_instance {
                return None;
            }
            Some(s.id.clone())
        })
    }

    /// Emit one-shot `active_cleared` to focused Consumers that observed `{ "active": true }`
    /// for `session_id`, suppressing delivery to `exclude_conn` (winning claimer, RFC §6.3).
    fn notify_active_cleared(&mut self, session_id: &str, exclude_conn: Option<&str>) {
        let mut to_notify = Vec::new();
        if let Some(focus) = &mut self.focus {
            let matching: Vec<ConnId> = focus
                .active_watchers
                .iter()
                .filter(|(_, sid)| sid.as_str() == session_id)
                .map(|(cid, _)| cid.clone())
                .collect();
            for cid in matching {
                focus.active_watchers.remove(&cid);
                if exclude_conn != Some(cid.as_str()) {
                    to_notify.push(cid);
                }
            }
        }
        to_notify.sort();
        for cid in to_notify {
            if self.peers.contains_key(&cid) {
                self.emit_consumer(&cid, ConsumerEvent::ActiveCleared);
            }
        }
    }

    fn reply_ok<T: Serialize>(&mut self, conn: &str, id: u32, payload: &T) {
        if let Some(peer) = self.peers.get_mut(conn) {
            peer.in_flight_ids.remove(&id);
        }
        let ok = serde_json::to_value(payload).expect("serialize ok reply");
        self.actions.push(CoreAction::ReplyOk {
            conn: conn.to_string(),
            id,
            ok,
        });
    }

    fn reply_error(&mut self, conn: &str, id: u32, error: ApiError) {
        if let Some(peer) = self.peers.get_mut(conn) {
            peer.in_flight_ids.remove(&id);
        }
        self.actions.push(CoreAction::ReplyError {
            conn: conn.to_string(),
            id,
            error,
        });
    }

    fn emit_consumer(&mut self, conn: &str, event: ConsumerEvent) {
        self.actions.push(CoreAction::ConsumerEvent {
            conn: conn.to_string(),
            event,
        });
    }

    fn emit_provider(&mut self, conn: &str, event: ProviderEvent) {
        self.actions.push(CoreAction::ProviderEvent {
            conn: conn.to_string(),
            event,
        });
    }
}
