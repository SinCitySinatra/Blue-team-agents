import type { ThreatIntelResult, AbuseIPDBResult, GreyNoiseResult, PulsediveResult, AlienVaultResult, OpenPhishResult, AgentLog } from '@/types/agents';

export class ThreatIntelQuerierAgent {
  id = 'threat-intel-querier-agent';
  name = 'Threat Intel Querier Agent';
  status: 'active' | 'idle' | 'error' | 'warning' = 'idle';
  logs: AgentLog[] = [];
  
  private cache: Map<string, { result: ThreatIntelResult; timestamp: number }> = new Map();
  private readonly CACHE_TTL = 3600000; // 1 hour
  private blocklists: Map<string, Set<string>> = new Map();
  private knownLLMProbeASNs: Set<string> = new Set();
  
  // API endpoints (would use actual API keys in production)
  private readonly APIS = {
    abuseipdb: 'https://api.abuseipdb.com/api/v2/check',
    greynoise: 'https://api.greynoise.io/v3/community',
    pulsedive: 'https://pulsedive.com/api/info.php',
    alienvault: 'https://otx.alienvault.com/api/v1/indicators',
    openphish: 'https://openphish.com/feed.txt'
  };

  // Known malicious ASNs that frequently probe LLM endpoints
  private readonly SUSPICIOUS_ASNS = [
    'AS14061', // DigitalOcean (frequently abused)
    'AS16276', // OVH (frequently abused)
    'AS20473', // Choopa/Constant
    'AS51167', // Contabo
    'AS57043', // Hostkey
    'AS60068', // CDN77
    'AS63949', // Linode
    'AS8100',  // QuadraNet
    'AS9009',  // M247
    'AS206092', // NetStack
  ];

  constructor() {
    this.log('info', 'Threat Intel Querier Agent initialized');
    this.initializeBlocklists();
    this.knownLLMProbeASNs = new Set(this.SUSPICIOUS_ASNS);
  }

  start(): void {
    this.status = 'active';
    this.log('info', 'Threat Intel Querier Agent started - Querying threat feeds');
    
    // Start cache cleanup
    setInterval(() => this.cleanupCache(), 600000); // 10 minutes
    
    // Start blocklist refresh
    setInterval(() => this.refreshBlocklists(), 1800000); // 30 minutes
  }

  stop(): void {
    this.status = 'idle';
    this.log('info', 'Threat Intel Querier Agent stopped');
  }

  async queryIndicator(
    query: string,
    queryType: ThreatIntelResult['queryType']
  ): Promise<ThreatIntelResult> {
    const cacheKey = `${queryType}:${query}`;
    
    // Check cache first
    const cached = this.cache.get(cacheKey);
    if (cached && Date.now() - cached.timestamp < this.CACHE_TTL) {
      this.log('info', `Cache hit for ${query}`);
      return cached.result;
    }

    this.log('info', `Querying threat intel for ${queryType}: ${query}`);

    const result: ThreatIntelResult = {
      query,
      queryType,
      timestamp: new Date().toISOString(),
      sources: {},
      aggregated: {
        malicious: false,
        confidence: 0,
        threatTypes: [],
        relatedIndicators: []
      }
    };

    try {
      // Query all sources in parallel
      const [abuseipdb, greynoise, pulsedive, alienvault, openphish] = await Promise.all([
        this.queryAbuseIPDB(query, queryType),
        this.queryGreyNoise(query, queryType),
        this.queryPulsedive(query, queryType),
        this.queryAlienVault(query, queryType),
        this.queryOpenPhish(query, queryType)
      ]);

      result.sources.abuseipdb = abuseipdb;
      result.sources.greynoise = greynoise;
      result.sources.pulsedive = pulsedive;
      result.sources.alienvault = alienvault;
      result.sources.openphish = openphish;

      // Aggregate results
      result.aggregated = this.aggregateResults(result.sources);

      // Cache result
      this.cache.set(cacheKey, { result, timestamp: Date.now() });

      // Log if malicious
      if (result.aggregated.malicious) {
        this.log('critical', `MALICIOUS INDICATOR DETECTED: ${query}`, {
          confidence: result.aggregated.confidence,
          threatTypes: result.aggregated.threatTypes
        });
        
        // Add to blocklist
        this.addToBlocklist(query, queryType, result.aggregated.threatTypes);
      }

    } catch (error) {
      this.log('error', `Query failed for ${query}: ${error instanceof Error ? error.message : 'Unknown error'}`);
    }

    return result;
  }

  private async queryAbuseIPDB(
    query: string,
    queryType: ThreatIntelResult['queryType']
  ): Promise<AbuseIPDBResult | undefined> {
    if (queryType !== 'ip') return undefined;

    // Simulated response - in production, use actual API
    const mockResponses: Record<string, AbuseIPDBResult> = {
      '185.220.101.42': {
        ipAddress: query,
        abuseConfidenceScore: 85,
        totalReports: 127,
        lastReportedAt: new Date().toISOString(),
        countryCode: 'RU',
        isp: 'Rostelecom',
        usageType: 'Commercial'
      },
      '203.0.113.45': {
        ipAddress: query,
        abuseConfidenceScore: 45,
        totalReports: 23,
        lastReportedAt: new Date(Date.now() - 86400000).toISOString(),
        countryCode: 'CN',
        isp: 'China Telecom',
        usageType: 'ISP'
      }
    };

    return mockResponses[query] || {
      ipAddress: query,
      abuseConfidenceScore: 0,
      totalReports: 0,
      lastReportedAt: ''
    };
  }

  private async queryGreyNoise(
    query: string,
    queryType: ThreatIntelResult['queryType']
  ): Promise<GreyNoiseResult | undefined> {
    if (queryType !== 'ip') return undefined;

    const mockResponses: Record<string, GreyNoiseResult> = {
      '185.220.101.42': {
        ip: query,
        noise: true,
        riot: false,
        classification: 'malicious',
        name: 'Mass Scanner',
        lastSeen: new Date().toISOString(),
        metadata: { category: 'scanning', os: 'unknown' }
      },
      '198.51.100.22': {
        ip: query,
        noise: true,
        riot: false,
        classification: 'benign',
        name: 'CDN Node',
        lastSeen: new Date().toISOString()
      }
    };

    return mockResponses[query] || {
      ip: query,
      noise: false,
      riot: false,
      classification: 'unknown',
      lastSeen: ''
    };
  }

  private async queryPulsedive(
    query: string,
    _queryType: ThreatIntelResult['queryType']
  ): Promise<PulsediveResult | undefined> {
    const mockResponses: Record<string, PulsediveResult> = {
      '185.220.101.42': {
        indicator: query,
        risk: 'high',
        stampAdded: new Date(Date.now() - 86400000 * 30).toISOString(),
        stampUpdated: new Date().toISOString(),
        threats: ['scanning', 'brute-force'],
        feeds: ['abuse.ch', 'EmergingThreats']
      },
      'malware.example.com': {
        indicator: query,
        risk: 'critical',
        stampAdded: new Date(Date.now() - 86400000 * 7).toISOString(),
        stampUpdated: new Date().toISOString(),
        threats: ['malware', 'c2'],
        feeds: ['MalwareBazaar', 'URLhaus']
      }
    };

    return mockResponses[query] || {
      indicator: query,
      risk: 'none',
      stampAdded: '',
      stampUpdated: '',
      threats: [],
      feeds: []
    };
  }

  private async queryAlienVault(
    query: string,
    queryType: ThreatIntelResult['queryType']
  ): Promise<AlienVaultResult | undefined> {
    const mockResponses: Record<string, AlienVaultResult> = {
      '185.220.101.42': {
        indicator: query,
        type: queryType,
        pulseCount: 15,
        pulses: ['Russian APT Activity', 'Scanning Campaign 2024'],
        reputation: -5
      },
      'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855': {
        indicator: query,
        type: 'hash',
        pulseCount: 42,
        pulses: ['Cobalt Strike Beacon', 'APT29 Toolset'],
        reputation: -10
      }
    };

    return mockResponses[query] || {
      indicator: query,
      type: queryType,
      pulseCount: 0,
      pulses: [],
      reputation: 0
    };
  }

  private async queryOpenPhish(
    query: string,
    queryType: ThreatIntelResult['queryType']
  ): Promise<OpenPhishResult | undefined> {
    if (queryType !== 'url') return undefined;

    const mockResponses: Record<string, OpenPhishResult> = {
      'https://phishing-example.com/login': {
        url: query,
        inDatabase: true,
        brand: 'Microsoft',
        discovered: new Date().toISOString()
      }
    };

    return mockResponses[query] || {
      url: query,
      inDatabase: false
    };
  }

  private aggregateResults(sources: ThreatIntelResult['sources']): ThreatIntelResult['aggregated'] {
    let malicious = false;
    let confidence = 0;
    const threatTypes: string[] = [];
    const relatedIndicators: string[] = [];

    // AbuseIPDB scoring
    if (sources.abuseipdb) {
      if (sources.abuseipdb.abuseConfidenceScore > 50) {
        malicious = true;
        confidence = Math.max(confidence, sources.abuseipdb.abuseConfidenceScore / 100);
        threatTypes.push('reported-malicious');
      }
    }

    // GreyNoise scoring
    if (sources.greynoise) {
      if (sources.greynoise.classification === 'malicious') {
        malicious = true;
        confidence = Math.max(confidence, 0.8);
        threatTypes.push('scanning-activity');
      }
      if (sources.greynoise.noise && sources.greynoise.classification !== 'benign') {
        threatTypes.push('internet-noise');
      }
    }

    // Pulsedive scoring
    if (sources.pulsedive) {
      if (sources.pulsedive.risk === 'high' || sources.pulsedive.risk === 'critical') {
        malicious = true;
        confidence = Math.max(confidence, sources.pulsedive.risk === 'critical' ? 0.95 : 0.75);
        threatTypes.push(...sources.pulsedive.threats);
      }
    }

    // AlienVault scoring
    if (sources.alienvault) {
      if (sources.alienvault.reputation < -3) {
        malicious = true;
        confidence = Math.max(confidence, Math.abs(sources.alienvault.reputation) / 10);
        threatTypes.push(...sources.alienvault.pulses.slice(0, 3));
      }
    }

    // OpenPhish scoring
    if (sources.openphish?.inDatabase) {
      malicious = true;
      confidence = Math.max(confidence, 0.95);
      threatTypes.push('phishing');
    }

    return {
      malicious,
      confidence,
      threatTypes: [...new Set(threatTypes)],
      relatedIndicators
    };
  }

  private initializeBlocklists(): void {
    this.blocklists.set('ips', new Set());
    this.blocklists.set('domains', new Set());
    this.blocklists.set('hashes', new Set());
    this.blocklists.set('urls', new Set());
  }

  private addToBlocklist(
    indicator: string,
    type: ThreatIntelResult['queryType'],
    threatTypes: string[]
  ): void {
    const listName = type === 'ip' ? 'ips' : type === 'domain' ? 'domains' : type === 'hash' ? 'hashes' : 'urls';
    const list = this.blocklists.get(listName);
    
    if (list) {
      list.add(indicator);
      this.log('info', `Added ${indicator} to ${listName} blocklist`, { threatTypes });
    }
  }

  private cleanupCache(): void {
    const now = Date.now();
    let cleaned = 0;
    
    for (const [key, entry] of this.cache) {
      if (now - entry.timestamp > this.CACHE_TTL) {
        this.cache.delete(key);
        cleaned++;
      }
    }
    
    this.log('info', `Cache cleanup complete. Removed ${cleaned} expired entries.`);
  }

  private async refreshBlocklists(): Promise<void> {
    this.log('info', 'Refreshing blocklists from threat feeds...');
    
    // In production, fetch fresh blocklists from feeds
    // For now, just log the current state
    for (const [name, list] of this.blocklists) {
      this.log('info', `Blocklist ${name}: ${list.size} entries`);
    }
  }

  isKnownLLMProbeASN(asn: string): boolean {
    return this.knownLLMProbeASNs.has(asn);
  }

  getBlocklist(type: string): string[] {
    return Array.from(this.blocklists.get(type) || []);
  }

  getAllBlocklists(): Record<string, string[]> {
    const result: Record<string, string[]> = {};
    for (const [name, list] of this.blocklists) {
      result[name] = Array.from(list);
    }
    return result;
  }

  async batchQuery(
    indicators: Array<{ query: string; type: ThreatIntelResult['queryType'] }>
  ): Promise<ThreatIntelResult[]> {
    this.log('info', `Starting batch query for ${indicators.length} indicators`);
    
    const results: ThreatIntelResult[] = [];
    
    // Process in batches of 10 to avoid rate limiting
    for (let i = 0; i < indicators.length; i += 10) {
      const batch = indicators.slice(i, i + 10);
      const batchResults = await Promise.all(
        batch.map(ind => this.queryIndicator(ind.query, ind.type))
      );
      results.push(...batchResults);
      
      // Small delay between batches
      if (i + 10 < indicators.length) {
        await new Promise(resolve => setTimeout(resolve, 1000));
      }
    }
    
    return results;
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
      nextRun: new Date(Date.now() + 1800000).toISOString(),
      metrics: {
        cacheSize: this.cache.size,
        blocklistEntries: Array.from(this.blocklists.values()).reduce((sum, list) => sum + list.size, 0),
        knownLLMASNs: this.knownLLMProbeASNs.size,
        apiEndpoints: Object.keys(this.APIS).length
      },
      logs: this.logs.slice(-50)
    };
  }

  exportToJSON(): string {
    return JSON.stringify({
      agent: this.getStatus(),
      blocklists: this.getAllBlocklists(),
      suspiciousASNs: Array.from(this.knownLLMProbeASNs),
      cacheStats: {
        size: this.cache.size,
        ttl: this.CACHE_TTL
      }
    }, null, 2);
  }
}

export const threatIntelQuerierAgent = new ThreatIntelQuerierAgent();
