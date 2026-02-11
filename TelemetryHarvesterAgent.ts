import type { TelemetryEvent, AgentLog } from '@/types/agents';

export class TelemetryHarvesterAgent {
  id = 'telemetry-harvester-agent';
  name = 'Telemetry Harvester Agent';
  status: 'active' | 'idle' | 'error' | 'warning' = 'idle';
  logs: AgentLog[] = [];
  
  private events: TelemetryEvent[] = [];
  private eventQueue: TelemetryEvent[] = [];
  private processingInterval: number = 5000; // 5 seconds
  private intervalId?: ReturnType<typeof setInterval>;
  
  // Pattern detection thresholds
  private readonly ANOMALY_THRESHOLDS = {
    requestsPerMinute: 100,
    failedLoginsPerMinute: 10,
    unique404sPerMinute: 20,
    honeypotTouchesPerHour: 5,
    credentialStuffingAttempts: 50
  };

  // Baseline statistics
  private baseline: Map<string, number> = new Map();
  private anomalies: Array<{ timestamp: string; type: string; details: any }> = [];

  constructor() {
    this.log('info', 'Telemetry Harvester Agent initialized');
  }

  start(): void {
    this.status = 'active';
    this.log('info', 'Telemetry Harvester Agent started - Processing real-time feeds');
    
    // Start event processing loop
    this.intervalId = setInterval(() => this.processEvents(), this.processingInterval);
    
    // Start simulated feed ingestion
    this.startSimulatedFeeds();
  }

  stop(): void {
    this.status = 'idle';
    if (this.intervalId) {
      clearInterval(this.intervalId);
      this.intervalId = undefined;
    }
    this.log('info', 'Telemetry Harvester Agent stopped');
  }

  ingestEvent(event: TelemetryEvent): void {
    this.eventQueue.push(event);
    
    // Immediate processing for critical events
    if (event.severity === 'critical') {
      this.processCriticalEvent(event);
    }
  }

  private async processEvents(): Promise<void> {
    if (this.eventQueue.length === 0) return;
    
    const batch = this.eventQueue.splice(0, 100); // Process up to 100 events at once
    
    for (const event of batch) {
      // Enrich event with additional context
      const enriched = await this.enrichEvent(event);
      
      // Store event
      this.events.push(enriched);
      
      // Run pattern detection
      this.detectPatterns(enriched);
      
      // Update baseline
      this.updateBaseline(enriched);
    }
    
    // Keep only last 100k events
    if (this.events.length > 100000) {
      this.events = this.events.slice(-100000);
    }
    
    if (batch.length > 0) {
      this.log('info', `Processed ${batch.length} telemetry events`, {
        queueSize: this.eventQueue.length,
        totalEvents: this.events.length
      });
    }
  }

  private async enrichEvent(event: TelemetryEvent): Promise<TelemetryEvent> {
    // Add geolocation if not present
    if (!event.raw.geo) {
      event.raw.geo = this.lookupGeo(event.sourceIp);
    }
    
    // Add ASN info
    if (!event.raw.asn) {
      event.raw.asn = this.lookupASN(event.sourceIp);
    }
    
    // Add threat score
    event.raw.threatScore = this.calculateThreatScore(event);
    
    return event;
  }

  private detectPatterns(event: TelemetryEvent): void {
    const now = Date.now();
    const windowStart = now - 60000; // 1 minute window
    
    // Get recent events from same IP
    const recentFromIp = this.events.filter(e => 
      e.sourceIp === event.sourceIp && 
      new Date(e.timestamp).getTime() > windowStart
    );

    // Pattern 1: Credential stuffing spike
    if (event.eventType === 'failed_login') {
      const failedLogins = recentFromIp.filter(e => e.eventType === 'failed_login');
      
      if (failedLogins.length >= this.ANOMALY_THRESHOLDS.failedLoginsPerMinute) {
        this.reportAnomaly('credential_stuffing_spike', {
          sourceIp: event.sourceIp,
          count: failedLogins.length,
          timeWindow: '1 minute',
          events: failedLogins.map(e => ({ timestamp: e.timestamp, path: e.path }))
        });
      }
    }

    // Pattern 2: Scanning behavior (many 404s)
    if (event.eventType === 'http_404') {
      const notFounds = recentFromIp.filter(e => e.eventType === 'http_404');
      const uniquePaths = new Set(notFounds.map(e => e.path));
      
      if (uniquePaths.size >= this.ANOMALY_THRESHOLDS.unique404sPerMinute) {
        this.reportAnomaly('directory_scanning', {
          sourceIp: event.sourceIp,
          uniquePaths: Array.from(uniquePaths).slice(0, 10),
          totalRequests: notFounds.length
        });
      }
    }

    // Pattern 3: Honeypot touch + other suspicious activity
    if (event.source === 'honeypot') {
      const honeypotTouches = this.events.filter(e => 
        e.source === 'honeypot' && 
        e.sourceIp === event.sourceIp &&
        new Date(e.timestamp).getTime() > now - 3600000 // 1 hour
      );
      
      const wafBlocks = this.events.filter(e => 
        e.source === 'cloudflare' && 
        e.eventType === 'waf_block' &&
        e.sourceIp === event.sourceIp &&
        new Date(e.timestamp).getTime() > now - 3600000
      );

      if (honeypotTouches.length > 0 && wafBlocks.length > 0) {
        this.reportAnomaly('multi_vector_attack', {
          sourceIp: event.sourceIp,
          honeypotTouches: honeypotTouches.length,
          wafBlocks: wafBlocks.length,
          recommendation: 'Immediate ban recommended'
        });
      }
    }

    // Pattern 4: High volume from single IP
    if (recentFromIp.length >= this.ANOMALY_THRESHOLDS.requestsPerMinute) {
      this.reportAnomaly('high_volume_requests', {
        sourceIp: event.sourceIp,
        requestsPerMinute: recentFromIp.length,
        userAgent: event.userAgent
      });
    }

    // Pattern 5: Token spam / DoS attempt
    if (event.eventType === 'llm_token_spam') {
      const tokenSpam = recentFromIp.filter(e => e.eventType === 'llm_token_spam');
      const totalTokens = tokenSpam.reduce((sum, e) => sum + (e.raw.tokens || 0), 0);
      
      if (totalTokens > 100000) { // 100k tokens in 1 minute
        this.reportAnomaly('token_spam_dos', {
          sourceIp: event.sourceIp,
          totalTokens,
          requestCount: tokenSpam.length,
          recommendation: 'Rate limit or block immediately'
        });
      }
    }

    // Pattern 6: LLM endpoint probing
    if (event.path?.includes('/v1/') && event.path?.includes('chat')) {
      const llmProbes = recentFromIp.filter(e => 
        e.path?.includes('/v1/') && e.path?.includes('chat')
      );
      
      if (llmProbes.length >= 20) {
        this.reportAnomaly('llm_endpoint_probing', {
          sourceIp: event.sourceIp,
          probeCount: llmProbes.length,
          endpoints: [...new Set(llmProbes.map(e => e.path))]
        });
      }
    }
  }

  private updateBaseline(event: TelemetryEvent): void {
    const hour = new Date(event.timestamp).getHours();
    const key = `${event.eventType}_${hour}`;
    
    const current = this.baseline.get(key) || 0;
    this.baseline.set(key, current + 1);
  }

  private reportAnomaly(type: string, details: any): void {
    const anomaly = {
      timestamp: new Date().toISOString(),
      type,
      details
    };
    
    this.anomalies.push(anomaly);
    
    this.log('warn', `Anomaly detected: ${type}`, details);
    
    // Emit anomaly event for Alert Blaster
    if (typeof window !== 'undefined') {
      window.dispatchEvent(new CustomEvent('agent:telemetry:anomaly', { 
        detail: anomaly 
      }));
    }
  }

  private processCriticalEvent(event: TelemetryEvent): void {
    this.log('critical', `CRITICAL EVENT: ${event.eventType} from ${event.sourceIp}`, event);
    
    // Immediate alert for critical events
    if (typeof window !== 'undefined') {
      window.dispatchEvent(new CustomEvent('agent:telemetry:critical', { 
        detail: event 
      }));
    }
  }

  private lookupGeo(ip: string): { country: string; city: string; lat: number; lon: number } {
    // Simulated geo lookup
    const mockGeo: Record<string, { country: string; city: string; lat: number; lon: number }> = {
      '185.220.101.42': { country: 'RU', city: 'Moscow', lat: 55.7558, lon: 37.6173 },
      '203.0.113.45': { country: 'CN', city: 'Beijing', lat: 39.9042, lon: 116.4074 },
      '198.51.100.22': { country: 'US', city: 'Los Angeles', lat: 34.0522, lon: -118.2437 }
    };
    
    return mockGeo[ip] || { country: 'Unknown', city: 'Unknown', lat: 0, lon: 0 };
  }

  private lookupASN(ip: string): { asn: string; isp: string; type: string } {
    // Simulated ASN lookup
    const mockASN: Record<string, { asn: string; isp: string; type: string }> = {
      '185.220.101.42': { asn: 'AS12389', isp: 'Rostelecom', type: 'ISP' },
      '203.0.113.45': { asn: 'AS4134', isp: 'China Telecom', type: 'ISP' },
      '198.51.100.22': { asn: 'AS14061', isp: 'DigitalOcean', type: 'Hosting' }
    };
    
    return mockASN[ip] || { asn: 'AS00000', isp: 'Unknown', type: 'Unknown' };
  }

  private calculateThreatScore(event: TelemetryEvent): number {
    let score = 0;
    
    // Base score from event severity
    switch (event.severity) {
      case 'critical': score += 50; break;
      case 'high': score += 30; break;
      case 'medium': score += 15; break;
      case 'low': score += 5; break;
    }
    
    // Increase for suspicious paths
    if (event.path) {
      if (event.path.includes('admin')) score += 10;
      if (event.path.includes('config')) score += 15;
      if (event.path.includes('.env')) score += 20;
      if (event.path.includes('wp-admin')) score += 10;
      if (event.path.includes('phpmyadmin')) score += 15;
    }
    
    // Increase for suspicious user agents
    if (event.userAgent) {
      const ua = event.userAgent.toLowerCase();
      if (ua.includes('sqlmap')) score += 30;
      if (ua.includes('nikto')) score += 25;
      if (ua.includes('nmap')) score += 25;
      if (ua.includes('masscan')) score += 30;
      if (ua.includes('curl') || ua.includes('wget')) score += 5;
    }
    
    return Math.min(score, 100);
  }

  private startSimulatedFeeds(): void {
    // Simulate incoming telemetry from various sources
    setInterval(() => {
      if (Math.random() > 0.7) { // 30% chance to generate event
        this.generateSimulatedEvent();
      }
    }, 2000);
  }

  private generateSimulatedEvent(): void {
    const sources: TelemetryEvent['source'][] = ['cloudflare', 'nginx', 'suricata', 'wazuh', 'honeypot'];
    const severities: TelemetryEvent['severity'][] = ['info', 'low', 'medium', 'high', 'critical'];
    const eventTypes = ['http_request', 'failed_login', 'waf_block', 'honeypot_hit', 'malware_detected', 'http_404'];
    
    const source = sources[Math.floor(Math.random() * sources.length)];
    const severity = severities[Math.floor(Math.random() * severities.length)];
    const eventType = eventTypes[Math.floor(Math.random() * eventTypes.length)];
    
    const event: TelemetryEvent = {
      eventId: `evt-${Date.now()}-${Math.random().toString(36).substr(2, 9)}`,
      timestamp: new Date().toISOString(),
      source,
      eventType,
      severity,
      sourceIp: `198.51.100.${Math.floor(Math.random() * 255)}`,
      destinationIp: '203.0.113.10',
      port: [80, 443, 22, 8080, 3000][Math.floor(Math.random() * 5)],
      method: ['GET', 'POST', 'PUT', 'DELETE'][Math.floor(Math.random() * 4)],
      path: ['/api/v1/chat', '/admin', '/.env', '/wp-admin', '/login'][Math.floor(Math.random() * 5)],
      userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
      raw: {}
    };
    
    this.ingestEvent(event);
  }

  getEvents(filter?: { source?: string; severity?: string; ip?: string; limit?: number }): TelemetryEvent[] {
    let filtered = this.events;
    
    if (filter?.source) {
      filtered = filtered.filter(e => e.source === filter.source);
    }
    
    if (filter?.severity) {
      filtered = filtered.filter(e => e.severity === filter.severity);
    }
    
    if (filter?.ip) {
      filtered = filtered.filter(e => e.sourceIp === filter.ip);
    }
    
    if (filter?.limit) {
      filtered = filtered.slice(-filter.limit);
    }
    
    return filtered;
  }

  getAnomalies(limit: number = 100): Array<{ timestamp: string; type: string; details: any }> {
    return this.anomalies.slice(-limit);
  }

  getStatistics(): object {
    const now = Date.now();
    const hourAgo = now - 3600000;
    
    const recentEvents = this.events.filter(e => 
      new Date(e.timestamp).getTime() > hourAgo
    );
    
    return {
      totalEvents: this.events.length,
      eventsLastHour: recentEvents.length,
      eventsPerSecond: (recentEvents.length / 3600).toFixed(2),
      bySource: this.groupBy(this.events, 'source'),
      bySeverity: this.groupBy(this.events, 'severity'),
      uniqueIPs: new Set(this.events.map(e => e.sourceIp)).size,
      anomaliesDetected: this.anomalies.length
    };
  }

  private groupBy(events: TelemetryEvent[], key: keyof TelemetryEvent): Record<string, number> {
    return events.reduce((acc, event) => {
      const value = String(event[key]);
      acc[value] = (acc[value] || 0) + 1;
      return acc;
    }, {} as Record<string, number>);
  }

  private log(level: AgentLog['level'], message: string, data?: Record<string, any>): void {
    const logEntry: AgentLog = {
      timestamp: new Date().toISOString(),
      level,
      message,
      data
    };
    this.logs.push(logEntry);
    
    if (this.logs.length > 1000) {
      this.logs = this.logs.slice(-1000);
    }

    console.log(`[${this.name}] ${level.toUpperCase()}: ${message}`, data || '');
  }

  getStatus() {
    return {
      id: this.id,
      name: this.name,
      status: this.status,
      lastRun: new Date().toISOString(),
      nextRun: new Date(Date.now() + this.processingInterval).toISOString(),
      metrics: {
        totalEvents: this.events.length,
        queueSize: this.eventQueue.length,
        anomaliesDetected: this.anomalies.length,
        eventsPerSecond: (this.events.length / 3600).toFixed(2)
      },
      logs: this.logs.slice(-50)
    };
  }

  exportToJSON(): string {
    return JSON.stringify({
      agent: this.getStatus(),
      statistics: this.getStatistics(),
      recentAnomalies: this.anomalies.slice(-50),
      recentEvents: this.events.slice(-100)
    }, null, 2);
  }
}

export const telemetryHarvesterAgent = new TelemetryHarvesterAgent();
