import type { ReconReport, EndpointFinding, ServiceFinding, RiskIndicator, AgentLog } from '@/types/agents';

export class ReconAgent {
  id = 'recon-agent';
  name = 'Recon Agent';
  status: 'active' | 'idle' | 'error' | 'warning' = 'idle';
  logs: AgentLog[] = [];
  
  private scanInterval: number = 300000; // 5 minutes
  private intervalId?: ReturnType<typeof setInterval>;
  private knownEndpoints: Set<string> = new Set();
  private lastReport?: ReconReport;

  constructor() {
    this.log('info', 'Recon Agent initialized - Passive scanning mode');
  }

  start(): void {
    this.status = 'active';
    this.log('info', 'Recon Agent started - Monitoring for exposed endpoints');
    
    // Initial scan
    this.performScan();
    
    // Schedule recurring scans
    this.intervalId = setInterval(() => this.performScan(), this.scanInterval);
  }

  stop(): void {
    this.status = 'idle';
    if (this.intervalId) {
      clearInterval(this.intervalId);
      this.intervalId = undefined;
    }
    this.log('info', 'Recon Agent stopped');
  }

  private async performScan(): Promise<void> {
    const scanStart = Date.now();
    this.log('info', 'Starting passive reconnaissance scan');

    try {
      // Simulate passive scans from multiple sources
      const shodanResults = await this.queryShodan();
      const censysResults = await this.queryCensys();
      const greynoiseResults = await this.queryGreyNoise();
      const internalResults = await this.queryInternalTelemetry();

      const allFindings = [
        ...shodanResults,
        ...censysResults,
        ...greynoiseResults,
        ...internalResults
      ];

      // Identify new endpoints
      const newEndpoints: EndpointFinding[] = [];
      const exposedServices: ServiceFinding[] = [];
      const riskIndicators: RiskIndicator[] = [];

      for (const finding of allFindings) {
        const endpointKey = `${finding.ip}:${finding.port}`;
        
        if (!this.knownEndpoints.has(endpointKey)) {
          this.knownEndpoints.add(endpointKey);
          newEndpoints.push(finding);
          
          if (finding.riskLevel === 'critical' || finding.riskLevel === 'high') {
            this.log('critical', `New high-risk endpoint discovered: ${endpointKey}`, { finding });
          }
        }

        // Check for exposed services
        if (finding.service && this.isSensitiveService(finding.service)) {
          exposedServices.push({
            ip: finding.ip,
            port: finding.port,
            service: finding.service,
            version: finding.banner,
            vulnerabilities: this.estimateVulnerabilities(finding.service, finding.banner),
            exploitable: finding.riskLevel === 'critical' || finding.riskLevel === 'high'
          });
        }
      }

      // Generate risk indicators
      riskIndicators.push(...this.analyzeRiskPatterns(allFindings));

      const report: ReconReport = {
        scanId: `recon-${scanStart}`,
        timestamp: new Date().toISOString(),
        findings: {
          newEndpoints,
          exposedServices,
          riskIndicators
        },
        summary: {
          totalScanned: allFindings.length,
          newFindings: newEndpoints.length,
          criticalCount: newEndpoints.filter(e => e.riskLevel === 'critical').length,
          highCount: newEndpoints.filter(e => e.riskLevel === 'high').length,
          mediumCount: newEndpoints.filter(e => e.riskLevel === 'medium').length,
          lowCount: newEndpoints.filter(e => e.riskLevel === 'low').length
        }
      };

      this.lastReport = report;
      
      this.log('info', `Scan complete: ${report.summary.newFindings} new findings`, {
        scanId: report.scanId,
        summary: report.summary
      });

      // Emit report for other agents
      this.emitReport(report);

    } catch (error) {
      this.status = 'error';
      this.log('error', `Scan failed: ${error instanceof Error ? error.message : 'Unknown error'}`);
    }
  }

  private async queryShodan(): Promise<EndpointFinding[]> {
    // Simulated Shodan API query - in production, use actual API
    const simulatedFindings: EndpointFinding[] = [
      {
        ip: '203.0.113.45',
        port: 8080,
        service: 'http',
        banner: 'nginx/1.18.0',
        source: 'shodan',
        firstSeen: new Date().toISOString(),
        riskLevel: 'medium',
        tags: ['web', 'api', 'exposed']
      },
      {
        ip: '198.51.100.22',
        port: 22,
        service: 'ssh',
        banner: 'OpenSSH_8.2p1',
        source: 'shodan',
        firstSeen: new Date().toISOString(),
        riskLevel: 'high',
        tags: ['ssh', 'exposed-admin']
      }
    ];

    this.log('info', 'Shodan query complete', { count: simulatedFindings.length });
    return simulatedFindings;
  }

  private async queryCensys(): Promise<EndpointFinding[]> {
    // Simulated Censys API query
    const simulatedFindings: EndpointFinding[] = [
      {
        ip: '192.0.2.100',
        port: 443,
        service: 'https',
        banner: 'Apache/2.4.41',
        source: 'censys',
        firstSeen: new Date().toISOString(),
        riskLevel: 'low',
        tags: ['web', 'tls']
      }
    ];

    this.log('info', 'Censys query complete', { count: simulatedFindings.length });
    return simulatedFindings;
  }

  private async queryGreyNoise(): Promise<EndpointFinding[]> {
    // Simulated GreyNoise query - focuses on noise/scanning IPs
    const simulatedFindings: EndpointFinding[] = [
      {
        ip: '185.220.101.42',
        port: 80,
        service: 'http',
        source: 'greynoise',
        firstSeen: new Date().toISOString(),
        riskLevel: 'high',
        tags: ['scanning', 'suspicious', 'mass-scan']
      }
    ];

    this.log('info', 'GreyNoise query complete', { count: simulatedFindings.length });
    return simulatedFindings;
  }

  private async queryInternalTelemetry(): Promise<EndpointFinding[]> {
    // Query internal logs for exposed endpoints
    const simulatedFindings: EndpointFinding[] = [];
    
    // In production, this would query actual internal logs
    this.log('info', 'Internal telemetry query complete', { count: simulatedFindings.length });
    return simulatedFindings;
  }

  private isSensitiveService(service: string): boolean {
    const sensitive = ['ssh', 'rdp', 'telnet', 'ftp', 'mysql', 'postgres', 'redis', 'mongodb', 'elasticsearch', 'kibana'];
    return sensitive.some(s => service.toLowerCase().includes(s));
  }

  private estimateVulnerabilities(service: string, banner?: string): string[] {
    const vulns: string[] = [];
    
    if (banner) {
      if (banner.includes('1.18.0') && service.includes('nginx')) {
        vulns.push('CVE-2021-23017', 'CVE-2022-41741');
      }
      if (banner.includes('8.2') && service.includes('ssh')) {
        vulns.push('CVE-2020-15778');
      }
    }
    
    return vulns;
  }

  private analyzeRiskPatterns(findings: EndpointFinding[]): RiskIndicator[] {
    const indicators: RiskIndicator[] = [];
    
    // Check for admin panels exposed
    const adminExposed = findings.filter(f => 
      f.tags.includes('exposed-admin') || f.port === 22 || f.port === 3389
    );
    
    if (adminExposed.length > 0) {
      indicators.push({
        type: 'exposed_admin_interfaces',
        description: 'Administrative interfaces exposed to internet',
        confidence: 0.9,
        relatedIps: adminExposed.map(f => f.ip)
      });
    }

    // Check for database exposure
    const dbExposed = findings.filter(f => 
      [3306, 5432, 27017, 6379, 9200].includes(f.port)
    );
    
    if (dbExposed.length > 0) {
      indicators.push({
        type: 'exposed_databases',
        description: 'Database services directly accessible',
        confidence: 0.95,
        relatedIps: dbExposed.map(f => f.ip)
      });
    }

    // Check for API exposure patterns
    const apiEndpoints = findings.filter(f => 
      f.tags.includes('api') || f.banner?.includes('/v1/') || f.banner?.includes('/api/')
    );
    
    if (apiEndpoints.length > 0) {
      indicators.push({
        type: 'api_surface_exposure',
        description: 'API endpoints visible in scan data',
        confidence: 0.85,
        relatedIps: apiEndpoints.map(f => f.ip)
      });
    }

    return indicators;
  }

  private emitReport(report: ReconReport): void {
    // Emit event for other agents to consume
    if (typeof window !== 'undefined') {
      window.dispatchEvent(new CustomEvent('agent:recon:report', { 
        detail: report 
      }));
    }
  }

  private log(level: AgentLog['level'], message: string, data?: Record<string, any>): void {
    const logEntry: AgentLog = {
      timestamp: new Date().toISOString(),
      level,
      message,
      data
    };
    this.logs.push(logEntry);
    
    // Keep only last 1000 logs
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
      lastRun: this.lastReport?.timestamp || new Date().toISOString(),
      nextRun: new Date(Date.now() + this.scanInterval).toISOString(),
      metrics: {
        knownEndpoints: this.knownEndpoints.size,
        totalScans: this.logs.filter(l => l.message.includes('Scan complete')).length,
        criticalFindings: this.lastReport?.summary.criticalCount || 0
      },
      logs: this.logs.slice(-50)
    };
  }

  getLastReport(): ReconReport | undefined {
    return this.lastReport;
  }

  exportToJSON(): string {
    return JSON.stringify({
      agent: this.getStatus(),
      knownEndpoints: Array.from(this.knownEndpoints),
      lastReport: this.lastReport
    }, null, 2);
  }
}

export const reconAgent = new ReconAgent();
