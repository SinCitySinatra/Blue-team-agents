import type { AttackerProfile, StateRecord, AgentLog } from '@/types/agents';

export class StateKeeperAgent {
  id = 'state-keeper-agent';
  name = 'State Keeper Agent';
  status: 'active' | 'idle' | 'error' | 'warning' = 'idle';
  logs: AgentLog[] = [];
  
  // In-memory state stores (in production, use Redis/Postgres)
  private redis: Map<string, StateRecord> = new Map();
  private postgres: Map<string, any> = new Map();
  
  // Specialized stores
  private attackerProfiles: Map<string, AttackerProfile> = new Map();
  private ipHistory: Map<string, Array<{ timestamp: string; event: string; data: any }>> = new Map();
  private blockHistory: Array<{ ip: string; timestamp: string; reason: string; expiry?: string }> = [];
  private patternDatabase: Map<string, { count: number; firstSeen: string; lastSeen: string }> = new Map();
  
  // Auto-escalation configuration
  private readonly ESCALATION_RULES = {
    hitCount: 5,
    honeypotTouches: 2,
    wafBlocks: 10,
    failedLogins: 20,
    daysSinceFirstSeen: 7
  };

  constructor() {
    this.log('info', 'State Keeper Agent initialized');
    this.initializeState();
  }

  start(): void {
    this.status = 'active';
    this.log('info', 'State Keeper Agent started - Managing persistent state');
    
    // Start cleanup tasks
    setInterval(() => this.cleanupExpiredRecords(), 300000); // 5 minutes
    setInterval(() => this.persistState(), 60000); // 1 minute
  }

  stop(): void {
    this.status = 'idle';
    this.persistState();
    this.log('info', 'State Keeper Agent stopped');
  }

  private initializeState(): void {
    // Load any persisted state (simulated)
    this.log('info', 'Initializing state stores');
  }

  // Redis-like operations
  async redisSet(key: string, value: any, ttl?: number): Promise<void> {
    const record: StateRecord = {
      key,
      value,
      ttl,
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
      tags: []
    };
    
    this.redis.set(key, record);
    
    if (ttl) {
      setTimeout(() => this.redisDelete(key), ttl * 1000);
    }
  }

  async redisGet(key: string): Promise<any> {
    const record = this.redis.get(key);
    return record?.value;
  }

  async redisDelete(deleteKey: string): Promise<void> {
    this.redis.delete(deleteKey);
  }

  async redisExpire(key: string, seconds: number): Promise<void> {
    const record = this.redis.get(key);
    if (record) {
      record.ttl = seconds;
      record.updatedAt = new Date().toISOString();
    }
  }

  // Postgres-like operations
  async pgInsert(table: string, data: any): Promise<void> {
    const key = `${table}:${data.id || Date.now()}`;
    this.postgres.set(key, {
      table,
      data,
      insertedAt: new Date().toISOString()
    });
  }

  async pgQuery(table: string, filter?: Record<string, any>): Promise<any[]> {
    const results: any[] = [];
    
    for (const [, record] of this.postgres) {
      if (record.table === table) {
        if (!filter || this.matchesFilter(record.data, filter)) {
          results.push(record.data);
        }
      }
    }
    
    return results;
  }

  async pgUpdate(table: string, id: string, updates: any): Promise<void> {
    const key = `${table}:${id}`;
    const record = this.postgres.get(key);
    
    if (record) {
      record.data = { ...record.data, ...updates, updatedAt: new Date().toISOString() };
    }
  }

  // Attacker profile management
  async getAttackerProfile(ip: string): Promise<AttackerProfile | undefined> {
    return this.attackerProfiles.get(ip);
  }

  async updateAttackerProfile(ip: string, updates: Partial<AttackerProfile>): Promise<AttackerProfile> {
    let profile = this.attackerProfiles.get(ip);
    
    if (!profile) {
      profile = {
        ip,
        firstSeen: new Date().toISOString(),
        lastSeen: new Date().toISOString(),
        hitCount: 0,
        honeypotTouches: 0,
        wafBlocks: 0,
        failedLogins: 0,
        patterns: [],
        payloads: [],
        threatIntel: [],
        riskScore: 0,
        autoEscalate: false,
        banned: false
      };
    }
    
    // Update fields
    Object.assign(profile, updates);
    profile.lastSeen = new Date().toISOString();
    
    // Recalculate risk score
    profile.riskScore = this.calculateRiskScore(profile);
    
    // Check for auto-escalation
    profile.autoEscalate = this.shouldAutoEscalate(profile);
    
    this.attackerProfiles.set(ip, profile);
    
    // Log if significant change
    if (updates.banned) {
      this.log('critical', `IP ${ip} has been banned`, { profile });
      this.blockHistory.push({
        ip,
        timestamp: new Date().toISOString(),
        reason: updates.banReason || 'Auto-ban',
        expiry: updates.banExpiry
      });
    }
    
    if (profile.autoEscalate && !updates.banned) {
      this.log('warn', `IP ${ip} marked for auto-escalation`, { 
        riskScore: profile.riskScore,
        hitCount: profile.hitCount 
      });
    }
    
    return profile;
  }

  async recordIpEvent(ip: string, event: string, data?: any): Promise<void> {
    const history = this.ipHistory.get(ip) || [];
    
    history.push({
      timestamp: new Date().toISOString(),
      event,
      data
    });
    
    // Keep only last 1000 events per IP
    if (history.length > 1000) {
      history.shift();
    }
    
    this.ipHistory.set(ip, history);
    
    // Update attacker profile if exists
    const profile = await this.getAttackerProfile(ip);
    if (profile) {
      await this.updateAttackerProfile(ip, { hitCount: profile.hitCount + 1 });
    }
  }

  async getIpHistory(ip: string, limit: number = 100): Promise<Array<{ timestamp: string; event: string; data: any }>> {
    const history = this.ipHistory.get(ip) || [];
    return history.slice(-limit);
  }

  // Pattern tracking
  async recordPattern(pattern: string, _context?: any): Promise<void> {
    const existing = this.patternDatabase.get(pattern);
    
    if (existing) {
      existing.count++;
      existing.lastSeen = new Date().toISOString();
    } else {
      this.patternDatabase.set(pattern, {
        count: 1,
        firstSeen: new Date().toISOString(),
        lastSeen: new Date().toISOString()
      });
    }
  }

  async getPatternStats(pattern: string): Promise<{ count: number; firstSeen: string; lastSeen: string } | undefined> {
    return this.patternDatabase.get(pattern);
  }

  // Honeypot intel
  async recordHoneypotTouch(ip: string, honeypotType: string, data?: any): Promise<void> {
    const profile = await this.getAttackerProfile(ip);
    
    if (profile) {
      await this.updateAttackerProfile(ip, {
        honeypotTouches: profile.honeypotTouches + 1
      });
    }
    
    await this.recordIpEvent(ip, 'honeypot_touch', { honeypotType, ...data });
  }

  // WAF block tracking
  async recordWAFBlock(ip: string, ruleId: string, data?: any): Promise<void> {
    const profile = await this.getAttackerProfile(ip);
    
    if (profile) {
      await this.updateAttackerProfile(ip, {
        wafBlocks: profile.wafBlocks + 1
      });
    }
    
    await this.recordIpEvent(ip, 'waf_block', { ruleId, ...data });
  }

  // Failed login tracking
  async recordFailedLogin(ip: string, username?: string, data?: any): Promise<void> {
    const profile = await this.getAttackerProfile(ip);
    
    if (profile) {
      await this.updateAttackerProfile(ip, {
        failedLogins: profile.failedLogins + 1
      });
    }
    
    await this.recordIpEvent(ip, 'failed_login', { username, ...data });
  }

  // Threat intel association
  async associateThreatIntel(ip: string, threatIntel: any): Promise<void> {
    const profile = await this.getAttackerProfile(ip);
    
    if (profile) {
      const threatIntelArray = profile.threatIntel || [];
      threatIntelArray.push(threatIntel);
      
      await this.updateAttackerProfile(ip, { threatIntel: threatIntelArray });
    }
  }

  // Ban management
  async banIp(ip: string, reason: string, duration?: number): Promise<void> {
    const expiry = duration ? new Date(Date.now() + duration * 1000).toISOString() : undefined;
    
    await this.updateAttackerProfile(ip, {
      banned: true,
      banReason: reason,
      banExpiry: expiry
    });
    
    // Set in Redis for quick lookup
    await this.redisSet(`ban:${ip}`, { reason, expiry }, duration);
  }

  async unbanIp(ip: string): Promise<void> {
    await this.updateAttackerProfile(ip, {
      banned: false,
      banReason: undefined,
      banExpiry: undefined
    });
    
    await this.redisDelete(`ban:${ip}`);
  }

  async isBanned(ip: string): Promise<{ banned: boolean; reason?: string; expiry?: string }> {
    const banRecord = await this.redisGet(`ban:${ip}`);
    
    if (banRecord) {
      return { banned: true, reason: banRecord.reason, expiry: banRecord.expiry };
    }
    
    const profile = await this.getAttackerProfile(ip);
    if (profile?.banned) {
      return { banned: true, reason: profile.banReason, expiry: profile.banExpiry };
    }
    
    return { banned: false };
  }

  // Auto-escalation logic
  private shouldAutoEscalate(profile: AttackerProfile): boolean {
    // Check escalation rules
    if (profile.hitCount >= this.ESCALATION_RULES.hitCount) return true;
    if (profile.honeypotTouches >= this.ESCALATION_RULES.honeypotTouches) return true;
    if (profile.wafBlocks >= this.ESCALATION_RULES.wafBlocks) return true;
    if (profile.failedLogins >= this.ESCALATION_RULES.failedLogins) return true;
    
    // Check if IP has history and is hitting again
    const daysSinceFirst = (Date.now() - new Date(profile.firstSeen).getTime()) / 86400000;
    if (daysSinceFirst >= this.ESCALATION_RULES.daysSinceFirstSeen && profile.hitCount > 0) {
      return true;
    }
    
    return false;
  }

  private calculateRiskScore(profile: AttackerProfile): number {
    let score = 0;
    
    // Base score from activity
    score += profile.hitCount * 2;
    score += profile.honeypotTouches * 25;
    score += profile.wafBlocks * 5;
    score += profile.failedLogins * 3;
    
    // Increase for threat intel
    if (profile.threatIntel.length > 0) {
      score += profile.threatIntel.length * 15;
    }
    
    // Increase for known patterns
    score += profile.patterns.length * 5;
    
    // Decay score over time if no recent activity
    const daysSinceLast = (Date.now() - new Date(profile.lastSeen).getTime()) / 86400000;
    score = Math.max(0, score - daysSinceLast * 5);
    
    return Math.min(score, 100);
  }

  // Cross-run memory
  async remember(key: string, value: any, ttl?: number): Promise<void> {
    await this.redisSet(`memory:${key}`, value, ttl);
    this.log('info', `Stored memory: ${key}`, { ttl });
  }

  async recall(key: string): Promise<any> {
    return this.redisGet(`memory:${key}`);
  }

  async forget(key: string): Promise<void> {
    await this.redisDelete(`memory:${key}`);
  }

  // Get IPs for auto-escalation
  async getAutoEscalateCandidates(): Promise<AttackerProfile[]> {
    const candidates: AttackerProfile[] = [];
    
    for (const [, profile] of this.attackerProfiles) {
      if (profile.autoEscalate && !profile.banned) {
        candidates.push(profile);
      }
    }
    
    return candidates.sort((a, b) => b.riskScore - a.riskScore);
  }

  // Get high-risk IPs
  async getHighRiskIPs(threshold: number = 50): Promise<AttackerProfile[]> {
    const highRisk: AttackerProfile[] = [];
    
    for (const [ip, profile] of this.attackerProfiles) {
      if (profile.riskScore >= threshold && !profile.banned) {
        highRisk.push(profile);
      }
    }
    
    return highRisk.sort((a, b) => b.riskScore - a.riskScore);
  }

  // Statistics
  getStatistics(): object {
    const profiles = Array.from(this.attackerProfiles.values());
    
    return {
      totalProfiles: profiles.length,
      bannedIPs: profiles.filter(p => p.banned).length,
      autoEscalatePending: profiles.filter(p => p.autoEscalate && !p.banned).length,
      highRiskIPs: profiles.filter(p => p.riskScore >= 50 && !p.banned).length,
      totalEvents: Array.from(this.ipHistory.values()).reduce((sum, h) => sum + h.length, 0),
      uniquePatterns: this.patternDatabase.size,
      redisKeys: this.redis.size,
      postgresRecords: this.postgres.size
    };
  }

  private matchesFilter(data: any, filter: Record<string, any>): boolean {
    for (const [key, value] of Object.entries(filter)) {
      if (data[key] !== value) {
        return false;
      }
    }
    return true;
  }

  private cleanupExpiredRecords(): void {
    const now = Date.now();
    let cleaned = 0;
    
    // Clean expired bans
    for (const [ip, profile] of this.attackerProfiles) {
      if (profile.banned && profile.banExpiry) {
        if (new Date(profile.banExpiry).getTime() < now) {
          this.unbanIp(ip);
          cleaned++;
        }
      }
    }
    
    this.log('info', `Cleaned up ${cleaned} expired records`);
  }

  private persistState(): void {
    // In production, this would write to actual Redis/Postgres
    this.log('info', 'State persisted', this.getStatistics());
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
      nextRun: new Date(Date.now() + 60000).toISOString(),
      metrics: this.getStatistics(),
      logs: this.logs.slice(-50)
    };
  }

  exportToJSON(): string {
    return JSON.stringify({
      agent: this.getStatus(),
      statistics: this.getStatistics(),
      highRiskProfiles: Array.from(this.attackerProfiles.values())
        .filter(p => p.riskScore >= 50)
        .slice(0, 50),
      recentBlocks: this.blockHistory.slice(-50),
      topPatterns: Array.from(this.patternDatabase.entries())
        .sort((a, b) => b[1].count - a[1].count)
        .slice(0, 20)
    }, null, 2);
  }
}

export const stateKeeperAgent = new StateKeeperAgent();
