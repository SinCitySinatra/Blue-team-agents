export interface AgentStatus {
  id: string;
  name: string;
  status: 'active' | 'idle' | 'error' | 'warning';
  lastRun: string;
  nextRun: string;
  metrics: Record<string, any>;
  logs: AgentLog[];
}

export interface AgentLog {
  timestamp: string;
  level: 'info' | 'warn' | 'error' | 'critical';
  message: string;
  data?: Record<string, any>;
}

export interface ReconReport {
  scanId: string;
  timestamp: string;
  findings: {
    newEndpoints: EndpointFinding[];
    exposedServices: ServiceFinding[];
    riskIndicators: RiskIndicator[];
  };
  summary: {
    totalScanned: number;
    newFindings: number;
    criticalCount: number;
    highCount: number;
    mediumCount: number;
    lowCount: number;
  };
}

export interface EndpointFinding {
  ip: string;
  port: number;
  service: string;
  banner?: string;
  source: 'shodan' | 'censys' | 'greynoise' | 'internal';
  firstSeen: string;
  riskLevel: 'critical' | 'high' | 'medium' | 'low';
  tags: string[];
}

export interface ServiceFinding {
  ip: string;
  port: number;
  service: string;
  version?: string;
  vulnerabilities: string[];
  exploitable: boolean;
}

export interface RiskIndicator {
  type: string;
  description: string;
  confidence: number;
  relatedIps: string[];
}

export interface WAFRule {
  id: string;
  name: string;
  description: string;
  expression: string;
  action: 'block' | 'challenge' | 'log' | 'js_challenge' | 'managed_challenge';
  priority: number;
  enabled: boolean;
  createdAt: string;
  hitCount: number;
}

export interface WAFRecommendation {
  ruleType: 'injection' | 'rate_limit' | 'bot_protection' | 'geo_block' | 'custom';
  pattern: string;
  suggestedRule: WAFRule;
  confidence: number;
  evidence: string[];
}

export interface HoneypotSession {
  sessionId: string;
  honeypotType: 'ssh' | 'http' | 'llm_proxy' | 'mysql' | 'rdp';
  attackerIp: string;
  startTime: string;
  endTime?: string;
  commands: string[];
  payloads: string[];
  filesUploaded: string[];
  fingerprint: AttackerFingerprint;
  tauntDelivered?: string;
}

export interface AttackerFingerprint {
  userAgent?: string;
  tools: string[];
  techniques: string[];
  malwareHashes: string[];
  geolocation?: {
    country: string;
    city: string;
    asn: string;
    isp: string;
  };
  behaviorProfile: 'script_kiddie' | 'automated' | 'red_team' | 'nation_state' | 'competitor' | 'unknown';
}

export interface PayloadAnalysis {
  payloadId: string;
  timestamp: string;
  source: 'honeypot' | 'upload' | 'email' | 'web';
  hash: {
    md5: string;
    sha1: string;
    sha256: string;
  };
  fileType: string;
  size: number;
  analysis: {
    strings: string[];
    iocs: string[];
    yaraMatches: string[];
    virusTotal?: VirusTotalReport;
    cobaltStrikeDetected: boolean;
    webshellDetected: boolean;
    obfuscationLevel: number;
  };
  verdict: 'malicious' | 'suspicious' | 'clean' | 'unknown';
  confidence: number;
}

export interface VirusTotalReport {
  scanId: string;
  positives: number;
  total: number;
  scanDate: string;
  permalink: string;
  detections: string[];
}

export interface TelemetryEvent {
  eventId: string;
  timestamp: string;
  source: 'cloudflare' | 'nginx' | 'suricata' | 'wazuh' | 'honeypot';
  eventType: string;
  severity: 'info' | 'low' | 'medium' | 'high' | 'critical';
  sourceIp: string;
  destinationIp?: string;
  port?: number;
  method?: string;
  path?: string;
  userAgent?: string;
  payload?: string;
  raw: Record<string, any>;
}

export interface ThreatIntelResult {
  query: string;
  queryType: 'ip' | 'domain' | 'hash' | 'url';
  timestamp: string;
  sources: {
    abuseipdb?: AbuseIPDBResult;
    greynoise?: GreyNoiseResult;
    pulsedive?: PulsediveResult;
    alienvault?: AlienVaultResult;
    openphish?: OpenPhishResult;
  };
  aggregated: {
    malicious: boolean;
    confidence: number;
    firstSeen?: string;
    lastSeen?: string;
    threatTypes: string[];
    relatedIndicators: string[];
  };
}

export interface AbuseIPDBResult {
  ipAddress: string;
  abuseConfidenceScore: number;
  totalReports: number;
  lastReportedAt: string;
  countryCode?: string;
  isp?: string;
  usageType?: string;
}

export interface GreyNoiseResult {
  ip: string;
  noise: boolean;
  riot: boolean;
  classification: string;
  name?: string;
  lastSeen: string;
  metadata?: Record<string, any>;
}

export interface PulsediveResult {
  indicator: string;
  risk: string;
  stampAdded: string;
  stampUpdated: string;
  threats: string[];
  feeds: string[];
}

export interface AlienVaultResult {
  indicator: string;
  type: string;
  pulseCount: number;
  pulses: string[];
  reputation: number;
}

export interface OpenPhishResult {
  url: string;
  inDatabase: boolean;
  brand?: string;
  discovered?: string;
}

export interface AlertMessage {
  alertId: string;
  timestamp: string;
  severity: 'info' | 'warning' | 'critical' | 'emergency';
  title: string;
  message: string;
  details: Record<string, any>;
  recommendedActions: string[];
  taunt?: string;
  channels: ('telegram' | 'slack' | 'discord' | 'email' | 'webhook')[];
}

export interface StateRecord {
  key: string;
  value: any;
  ttl?: number;
  createdAt: string;
  updatedAt: string;
  tags: string[];
}

export interface AttackerProfile {
  ip: string;
  firstSeen: string;
  lastSeen: string;
  hitCount: number;
  honeypotTouches: number;
  wafBlocks: number;
  failedLogins: number;
  patterns: string[];
  payloads: string[];
  threatIntel: ThreatIntelResult[];
  riskScore: number;
  autoEscalate: boolean;
  banned: boolean;
  banReason?: string;
  banExpiry?: string;
}

export interface SwarmCommand {
  commandId: string;
  timestamp: string;
  issuer?: string;
  targetAgents: string[];
  action: string;
  parameters: Record<string, any>;
  priority: number;
  executeAt?: string;
}

export interface SwarmMetrics {
  timestamp: string;
  activeAgents: number;
  totalEventsProcessed: number;
  eventsPerSecond: number;
  blockedAttacks: number;
  honeypotSessions: number;
  alertsSent: number;
  threatIntelQueries: number;
  averageResponseTime: number;
}
