export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';
export type AlertStatus = 'open' | 'investigating' | 'resolved' | 'false_positive';
export type IndicatorType = 'ip' | 'domain' | 'hash' | 'url' | 'email' | 'user_agent';

export interface SecurityEvent {
  id: string;
  timestamp: string;
  source_ip: string | null;
  destination_ip: string | null;
  source_port: number | null;
  destination_port: number | null;
  hostname: string | null;
  username: string | null;
  event_type: string;
  severity: Severity;
  category: string;
  log_type: string;
  message: string;
  raw_log: string | null;
  parsed_fields: Record<string, unknown> | null;
  tags: string[];
  rule_id: string | null;
  alert_id: string | null;
  ingested_at: string;
  received_at?: string;
  mitre_tactic: string | null;
  mitre_technique: string | null;
  risk_score?: number;
  normalized_fields?: Record<string, unknown> | null;
}

export interface Alert {
  id: string;
  title: string;
  description: string | null;
  severity: Severity;
  status: AlertStatus;
  rule_id: string | null;
  rule_name: string | null;
  event_ids: string[];
  source_ips: string[];
  affected_users: string[];
  affected_hosts: string[];
  mitre_tactic: string | null;
  mitre_technique: string | null;
  created_at: string;
  updated_at: string;
  resolved_at: string | null;
  triaged_at?: string | null;
  assigned_to: string | null;
  notes: string | null;
  false_positive_reason: string | null;
  event_count: number;
  escalated_at: string | null;
  sla_breach_at: string | null;
  hit_count?: number;
  risk_score?: number;
  dedup_key?: string;
}

export interface SavedSearch {
  id: string;
  name: string;
  description: string | null;
  query: string;
  created_at: string;
  updated_at: string;
}

export interface WatchlistEntry {
  id: string;
  entry_type: 'ip' | 'user' | 'hash' | 'domain';
  value: string;
  label: string | null;
  tags: string[] | null;
  notes: string | null;
  created_at: string;
}

export interface CorrelationRule {
  id: string;
  name: string;
  description: string | null;
  severity: Severity;
  category: string;
  condition: Record<string, unknown>;
  threshold: number;
  time_window: number;
  enabled: boolean;
  mitre_tactic: string | null;
  mitre_technique: string | null;
  mitre_techniques?: string[] | null;
  rule_uid?: string | null;
  source?: RuleSource;
  suppressed_count?: number;
  tags?: string[] | null;
  alert_title_template: string | null;
  alert_description_template: string | null;
  created_at: string;
  updated_at: string;
  trigger_count: number;
  last_triggered: string | null;
}

export type RuleSource = 'builtin' | 'sigma' | 'custom';

export interface ThreatIndicator {
  id: string;
  type: IndicatorType;
  value: string;
  confidence: number;
  severity: Severity;
  source: string;
  description: string | null;
  tags: string[];
  first_seen: string;
  last_seen: string;
  active: boolean;
  context: Record<string, unknown> | null;
}

export interface StatsOverview {
  total_events_today: number;
  open_alerts: number;
  active_rules: number;
  threats_detected: number;
  events_last_hour: number;
  critical_alerts: number;
  high_alerts: number;
}

export interface EventsOverTime {
  timestamp: string;
  count: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
}

export interface TopSource {
  source_ip: string;
  count: number;
  severity_breakdown: Record<string, number>;
}

export interface CategoryDistribution {
  category: string;
  count: number;
}

export interface SeverityDistribution {
  severity: string;
  count: number;
}

export interface DashboardStats {
  overview: StatsOverview;
  events_over_time: EventsOverTime[];
  top_sources: TopSource[];
  category_distribution: CategoryDistribution[];
  severity_distribution: SeverityDistribution[];
  recent_alerts: Alert[];
}

export interface PaginatedResponse<T> {
  items: T[];
  total: number;
  page: number;
  page_size: number;
  pages: number;
}

export interface EventFilters {
  page?: number;
  page_size?: number;
  severity?: Severity;
  category?: string;
  log_type?: string;
  source_ip?: string;
  hostname?: string;
  start_time?: string;
  end_time?: string;
  search?: string;
}

export interface AlertFilters {
  page?: number;
  page_size?: number;
  status?: AlertStatus;
  severity?: Severity;
}

export interface RuleFormData {
  name: string;
  description: string;
  severity: Severity;
  category: string;
  condition: Record<string, unknown>;
  threshold: number;
  time_window: number;
  enabled: boolean;
  mitre_tactic: string;
  mitre_technique: string;
  mitre_techniques?: string[];
  alert_title_template: string;
  alert_description_template: string;
}

export interface ThreatCheckResult {
  matched: boolean;
  indicator: ThreatIndicator | null;
}

export interface ThreatIndicatorFormData {
  type: IndicatorType;
  value: string;
  confidence: number;
  severity: Severity;
  source: string;
  description: string;
  tags: string[];
}

export interface AlertUpdateData {
  status?: AlertStatus;
  assigned_to?: string;
  notes?: string;
  false_positive_reason?: string;
}

// ── Case Management ──────────────────────────────────────────────
export type CaseStatus = 'open' | 'investigating' | 'contained' | 'resolved' | 'closed';

export interface Case {
  id: string;
  title: string;
  description: string | null;
  status: CaseStatus;
  severity: Severity;
  assigned_to: string | null;
  created_by: string;
  created_at: string;
  updated_at: string;
  closed_at: string | null;
  resolution_reason: string | null;
  tags: string[] | Record<string, unknown> | null;
  linked_alert_count: number;
  linked_event_count: number;
}

export interface CaseComment {
  id: string;
  case_id: string;
  author: string;
  body: string;
  created_at: string;
}

export interface CaseArtifact {
  id: string;
  case_id: string;
  artifact_type: string;
  value: string;
  description: string | null;
  added_by: string;
  created_at: string;
}

export interface CaseTimelineItem {
  ts: string;
  kind: 'event' | 'alert' | 'comment' | 'artifact';
  id: string;
  summary: string;
}

export interface CaseTask {
  id: string;
  case_id: string;
  title: string;
  description: string | null;
  assigned_to: string | null;
  due_at: string | null;
  completed: boolean;
  completed_at: string | null;
  completed_by: string | null;
  created_by: string;
  created_at: string;
  updated_at: string;
}

export interface CaseCreate {
  title: string;
  description?: string;
  severity: Severity;
  assigned_to?: string;
  tags?: string[];
}

// ── Compliance ───────────────────────────────────────────────────
export type ComplianceFramework = 'pci_dss' | 'hipaa' | 'gdpr' | 'soc2' | 'nist';
export type ReportStatus = 'pending' | 'completed' | 'failed';

export interface ComplianceReport {
  id: string;
  framework: ComplianceFramework;
  status: ReportStatus;
  generated_at: string | null;
  created_at: string;
  period_start: string | null;
  period_end: string | null;
  summary: Record<string, unknown> | null;
  error: string | null;
}

// ── UEBA ─────────────────────────────────────────────────────────
export interface UserBehaviorProfile {
  id: string;
  username: string;
  typical_hours: number[] | null;
  known_source_ips: string[] | null;
  event_count_30d: number;
  last_activity: string | null;
  updated_at: string;
}

export interface UEBAAnomaly {
  id: string;
  username: string;
  anomaly_type: string;
  score: number;
  detail: Record<string, unknown> | null;
  event_id: string | null;
  detected_at: string;
  acknowledged: boolean;
}

// ── Cloud Connectors ─────────────────────────────────────────────
export type ConnectorType = 'aws_cloudtrail' | 'azure_activity' | 'gcp_logging';

export interface CloudConnector {
  id: string;
  name: string;
  connector_type: ConnectorType;
  config: Record<string, unknown>;
  enabled: boolean;
  last_polled_at: string | null;
  last_error: string | null;
  health_status: 'disabled' | 'error' | 'never_polled' | 'stale' | 'healthy';
  freshness_limit_seconds: number;
  events_ingested: number;
  created_at: string;
}

// ── Retention ────────────────────────────────────────────────────
export interface RetentionPolicy {
  id: string;
  name: string;
  hot_days: number;
  cold_days: number;
  delete_after_cold: boolean;
  enabled: boolean;
  created_at: string;
}

// ── Playbooks ────────────────────────────────────────────────────
export interface PlaybookStep {
  action: string;
  params: Record<string, unknown>;
}

export interface Playbook {
  id: string;
  name: string;
  description: string | null;
  trigger_on: string;
  conditions: Record<string, unknown> | null;
  steps: PlaybookStep[];
  enabled: boolean;
  created_at: string;
  updated_at: string;
  run_count: number;
  last_run_at: string | null;
}

export interface PlaybookRun {
  id: string;
  playbook_id: string;
  triggered_by: string | null;
  started_at: string;
  finished_at: string | null;
  status: string;
  result: Record<string, unknown> | null;
  error: string | null;
}

// ── Assets ───────────────────────────────────────────────────────
export interface Asset {
  id: string;
  hostname: string;
  ip_addresses: string[] | null;
  os_type: string | null;
  os_version: string | null;
  asset_type: string;
  first_seen: string;
  last_seen: string;
  tags: string[] | null;
  criticality: string;
  cve_count: number;
}

export interface AssetSoftware {
  id: string;
  asset_id: string;
  name: string;
  version: string | null;
  cpe: string | null;
  last_scanned: string;
}

export interface AssetVulnerability {
  id: string;
  asset_id: string;
  cve_id: string;
  cvss_score: number | null;
  description: string | null;
  severity: string;
  published_at: string | null;
  fetched_at: string;
}

export type NetworkScanStatus = 'queued' | 'running' | 'completed' | 'failed';

export interface NetworkScan {
  id: string;
  target_cidr: string;
  ports: number[];
  status: NetworkScanStatus;
  created_by: string | null;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
  hosts_total: number;
  hosts_scanned: number;
  hosts_up: number;
  open_ports: number;
  error: string | null;
  options: Record<string, unknown> | null;
}

export interface NetworkScanHostService {
  port: number;
  protocol: string;
  service: string;
}

export interface NetworkScanHost {
  id: string;
  scan_id: string;
  ip_address: string;
  hostname: string | null;
  status: 'up' | 'down';
  latency_ms: number | null;
  open_ports: number[];
  services: NetworkScanHostService[];
  mac_address: string | null;
  os_guess: string | null;
  asset_id: string | null;
  scanned_at: string;
  error: string | null;
}

export interface NetworkScanDetail extends NetworkScan {
  hosts: NetworkScanHost[];
}

export interface NetworkScanCreate {
  target_cidr: string;
  ports?: string | number[];
}

// ── Integrations ─────────────────────────────────────────────────
export interface IntegrationConfig {
  id: string;
  name: string;
  integration_type: string;
  config: Record<string, unknown>;
  enabled: boolean;
  created_at: string;
}

// ── Threat Feeds ─────────────────────────────────────────────────
export interface ThreatFeedConnector {
  id: string;
  name: string;
  feed_type: string;
  url: string;
  api_key: string | null;
  last_pulled_at: string | null;
  pull_interval_hours: number;
  enabled: boolean;
  indicator_count: number;
  last_error: string | null;
  created_at: string;
}

// ── RBAC ─────────────────────────────────────────────────────────
export interface OrgUser {
  id: string;
  org_id: string;
  username: string;
  email: string | null;
  role: string;
  created_at: string;
}

export type TokenScope = 'full' | 'agent' | 'ingest';

export interface APIToken {
  id: string;
  username: string;
  description: string | null;
  scope?: TokenScope;
  expires_at: string | null;
  created_at: string;
  raw_token?: string;
}


// ─── Detection engineering ─────────────────────────────────────────────────

export interface RuleTestResult {
  rule: string;
  case: string;
  expect: string;
  alerts: number;
  passed: boolean;
  matched_events: number;
  total_events: number;
  suppressed: number;
  error: string | null;
}

export interface RuleTestRun {
  rule_id: string;
  passed: boolean;
  results: RuleTestResult[];
}

export type SigmaConflict = 'skip' | 'rename' | 'update';

export interface SigmaImportResult {
  name: string;
  rule_uid: string;
  enabled: boolean;
  warnings: string[];
  status: 'preview' | 'imported' | 'updated' | 'skipped';
  id?: string;
  reason?: string;
  rule?: Record<string, unknown> | null;
}

export interface SigmaImportResponse {
  dry_run: boolean;
  imported: number;
  updated: number;
  skipped: number;
  results: SigmaImportResult[];
}

export interface Suppression {
  id: string;
  rule_id: string | null;
  name: string;
  field: string | null;
  op: string;
  value: unknown;
  condition: Record<string, unknown> | null;
  reason: string | null;
  enabled: boolean;
  expires_at: string | null;
  hit_count: number;
  last_hit_at: string | null;
  created_by: string | null;
  created_at: string | null;
}

export interface SuppressionCreate {
  rule_id?: string | null;
  name: string;
  field: string;
  op: string;
  value: unknown;
  reason?: string;
  expires_at?: string | null;
}

export interface RuleMetric {
  rule_id: string;
  name: string;
  rule_uid: string | null;
  source: RuleSource;
  enabled: boolean;
  severity: Severity;
  mitre_technique: string | null;
  alerts: number;
  hits: number;
  by_status: Record<string, number>;
  open: number;
  false_positive_rate: number | null;
  mean_time_to_triage_min: number | null;
  mean_time_to_resolve_min: number | null;
  suppressed: number;
  trigger_count: number;
  last_triggered: string | null;
}

export interface DetectionMetrics {
  days: number;
  summary: {
    alerts: number;
    rules_firing: number;
    rules_enabled: number;
    silent_enabled_rules: number;
    false_positive_rate: number | null;
    mean_time_to_triage_min: number | null;
    alerts_without_rule: number;
  };
  rules: RuleMetric[];
}

// ─── ATT&CK coverage ───────────────────────────────────────────────────────

export type CoverageStatus = 'covered' | 'partial' | 'disabled' | 'gap';

export interface CoverageRule {
  id: string;
  rule_uid: string | null;
  name: string;
  enabled: boolean;
  severity: Severity | null;
  source: RuleSource | null;
  tested: boolean | null;
}

export interface CoverageSubtechnique {
  id: string;
  name: string;
  status: CoverageStatus;
  rules: CoverageRule[];
  alerts: number;
}

export interface CoverageTechnique {
  id: string;
  name: string;
  status: CoverageStatus;
  url: string | null;
  platforms: string[] | null;
  rules: CoverageRule[];
  rule_count: number;
  alerts: number;
  subtechniques: CoverageSubtechnique[];
}

export interface CoverageTactic {
  id: string;
  name: string;
  shortname: string;
  total: number;
  covered: number;
  coverage_pct: number;
  techniques: CoverageTechnique[];
}

export interface AttackCoverage {
  attack_version: string | null;
  attribution: string | null;
  platforms: string[] | null;
  summary: {
    total_techniques: number;
    covered_techniques: number;
    coverage_pct: number;
    by_status: Partial<Record<CoverageStatus, number>>;
    rules_mapped: number;
    techniques_with_alerts: number;
  };
  tactics: CoverageTactic[];
  unknown_techniques: Record<string, string[]>;
}

// ─── AI agent ──────────────────────────────────────────────────────────────

export interface AgentEvidence {
  type: 'event' | 'alert' | 'enrichment' | 'asset' | 'rule' | 'note';
  ref: string;
  note?: string | null;
}

export type AgentActionStatus =
  | 'pending_approval' | 'approved' | 'rejected' | 'executed' | 'failed' | 'expired';

export interface AgentAction {
  id: string;
  created_at: string | null;
  action: 'block_ip' | 'disable_user' | 'isolate_host' | 'revoke_sessions';
  target: string;
  alert_id: string | null;
  justification: string;
  evidence: AgentEvidence[];
  requested_by: string;
  status: AgentActionStatus;
  decided_by: string | null;
  decided_at: string | null;
  decision_note: string | null;
  expires_at: string | null;
  result: Record<string, unknown> | null;
}

export type TriageVerdict = 'true_positive' | 'false_positive' | 'benign' | 'needs_review';

export interface AgentTriageReport {
  id: string;
  created_at: string | null;
  alert_id: string;
  agent: string;
  summary: string;
  verdict: TriageVerdict;
  confidence: number;
  evidence: AgentEvidence[];
  recommended_actions: string[] | null;
  status: 'draft' | 'accepted' | 'discarded';
  reviewed_by: string | null;
  reviewed_at: string | null;
}

export interface AgentAuditEntry {
  id: string;
  created_at: string | null;
  agent: string;
  tool: string | null;
  session_id: string | null;
  method: string;
  path: string;
  query: string | null;
  status_code: number;
  allowed: boolean;
  duration_ms: number | null;
  client_ip: string | null;
}
