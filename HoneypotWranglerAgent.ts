import type { HoneypotSession, AttackerFingerprint, AgentLog } from '@/types/agents';

export class HoneypotWranglerAgent {
  id = 'honeypot-wrangler-agent';
  name = 'Honeypot Wrangler Agent';
  status: 'active' | 'idle' | 'error' | 'warning' = 'idle';
  logs: AgentLog[] = [];
  
  private activeSessions: Map<string, HoneypotSession> = new Map();
  private sessionHistory: HoneypotSession[] = [];
  private fingerprints: Map<string, AttackerFingerprint> = new Map();
  private honeypotEndpoints: string[] = [];
  
  // Savage taunts for different attacker types
  private readonly TAUNTS = {
    script_kiddie: [
      "Nice try skiddie — your IP's now in the naughty list. Enjoy the timeout! 🍼",
      "Aww, did you copy that from a YouTube tutorial? Try harder next time! 📚",
      "SQLmap won't save you here, little one. Go back to HackTheBox. 🎮",
      "We logged your mom's credit card buying those 'hacking courses'. 💳"
    ],
    automated: [
      "Bot detected and blackholed. Your operator will receive a participation trophy. 🤖",
      "Another scanner bites the dust. Your IP range is now radioactive. ☢️",
      "Automated tools detected. We've logged your C2 infrastructure. 🎯",
      "Scan complete: You found our honeypot. Achievement unlocked: BANNED 🏆"
    ],
    red_team: [
      "Red team activity detected. Your engagement just got more expensive. 💰",
      "Professional attempt noted. We're forwarding logs to your client. 📋",
      "Nice TTPs — we've added them to our detection rules. Thanks for the free intel! 🎁",
      "Red team confirmed. Your scope document didn't mention our honeypots, did it? 📄"
    ],
    competitor: [
      "Competitor recon detected. Your product team must be desperate. 🕵️",
      "Corporate espionage attempt logged. Legal team has been notified. ⚖️",
      "We see you checking our API. Build your own features, copycat. 🐱",
      "Competitor IP flagged. Your 'market research' just became public. 📊"
    ],
    nation_state: [
      "Advanced persistent threat detected. Welcome to the watchlist. 🚨",
      "Nation-state TTPs identified. Reported to relevant authorities. 🏛️",
      "APT activity confirmed. Your zero-days won't work on decoys. 🛡️",
      "State-sponsored attack logged. International incident report filed. 🌍"
    ],
    unknown: [
      "Suspicious activity detected. Your IP is now under enhanced monitoring. 👁️",
      "Unknown actor logged. We're watching you closer now. 🔍",
      "Anomaly detected. Your behavior pattern has been fingerprinted. 🎯",
      "Unclassified threat logged. Further analysis in progress. 🔬"
    ]
  };

  // Reverse shell lures for advanced honeypots
  private readonly REVERSE_SHELL_LURES = [
    {
      name: 'Fake Admin Panel',
      path: '/admin/config.php',
      content: '<?php // Fake config with honeytoken ?><?php $db_password = "honeytoken_{{TOKEN}}"; ?>',
      trigger: 'password'
    },
    {
      name: 'Fake SSH Key',
      path: '/.ssh/id_rsa',
      content: '-----BEGIN OPENSSH PRIVATE KEY-----\nFAKE_KEY_WITH_HONEYPOT_TOKEN_{{TOKEN}}\n-----END OPENSSH PRIVATE KEY-----',
      trigger: 'ssh'
    },
    {
      name: 'Fake API Key',
      path: '/api/.env',
      content: 'API_KEY=hk_live_honeytoken_{{TOKEN}}\nSECRET_KEY=sk_honeytoken_{{TOKEN}}',
      trigger: 'api_key'
    }
  ];

  constructor() {
    this.log('info', 'Honeypot Wrangler Agent initialized');
    this.deployHoneypots();
  }

  start(): void {
    this.status = 'active';
    this.log('info', 'Honeypot Wrangler Agent started - Monitoring deceptive endpoints');
    
    // Start session cleanup
    setInterval(() => this.cleanupOldSessions(), 300000); // 5 minutes
  }

  stop(): void {
    this.status = 'idle';
    this.log('info', 'Honeypot Wrangler Agent stopped');
  }

  private deployHoneypots(): void {
    // Deploy various honeypot types
    const honeypots = [
      { type: 'ssh', port: 2222, name: 'Cowrie SSH' },
      { type: 'http', port: 8080, name: 'Dionaea HTTP' },
      { type: 'llm_proxy', port: 3000, name: 'Fake LLM API' },
      { type: 'mysql', port: 3307, name: 'MySQL Honeypot' },
      { type: 'rdp', port: 3389, name: 'RDP Honeypot' }
    ];

    for (const hp of honeypots) {
      this.honeypotEndpoints.push(`0.0.0.0:${hp.port}`);
      this.log('info', `Deployed ${hp.name} honeypot on port ${hp.port}`);
    }

    // Deploy fake LLM API endpoints
    this.deployFakeLLMEndpoints();
  }

  private deployFakeLLMEndpoints(): void {
    const fakeEndpoints = [
      '/v1/chat/completions',
      '/v1/models',
      '/v1/embeddings',
      '/v1/images/generations',
      '/v1/audio/transcriptions',
      '/v1/moderations',
      '/v1/fine-tunes',
      '/v1/files'
    ];

    for (const endpoint of fakeEndpoints) {
      this.log('info', `Deployed fake LLM endpoint: ${endpoint}`);
    }
  }

  handleHoneypotHit(
    honeypotType: HoneypotSession['honeypotType'],
    attackerIp: string,
    data: {
      commands?: string[];
      payload?: string;
      userAgent?: string;
      authAttempt?: { username: string; password: string };
    }
  ): HoneypotSession {
    const sessionId = `session-${Date.now()}-${Math.random().toString(36).substr(2, 9)}`;
    
    // Fingerprint the attacker
    const fingerprint = this.fingerprintAttacker(attackerIp, data);
    
    const session: HoneypotSession = {
      sessionId,
      honeypotType,
      attackerIp,
      startTime: new Date().toISOString(),
      commands: data.commands || [],
      payloads: data.payload ? [data.payload] : [],
      filesUploaded: [],
      fingerprint
    };

    this.activeSessions.set(sessionId, session);
    
    // Determine attacker type and deliver appropriate taunt
    const attackerType = fingerprint.behaviorProfile;
    const taunt = this.selectTaunt(attackerType);
    session.tauntDelivered = taunt;

    this.log('critical', `HONEYPOT HIT: ${attackerIp} caught in ${honeypotType} honeypot`, {
      sessionId,
      attackerIp,
      honeypotType,
      attackerType,
      taunt
    });

    // Emit event for other agents
    this.emitHoneypotHit(session);

    // Check for credential stuffing patterns
    if (data.authAttempt) {
      this.analyzeCredentialAttempt(sessionId, data.authAttempt);
    }

    // Check for payload analysis needs
    if (data.payload) {
      this.requestPayloadAnalysis(sessionId, data.payload);
    }

    return session;
  }

  private fingerprintAttacker(
    ip: string,
    data: { commands?: string[]; userAgent?: string }
  ): AttackerFingerprint {
    const existing = this.fingerprints.get(ip);
    if (existing) return existing;

    const fingerprint: AttackerFingerprint = {
      userAgent: data.userAgent,
      tools: [],
      techniques: [],
      malwareHashes: [],
      geolocation: this.lookupGeolocation(ip),
      behaviorProfile: 'unknown'
    };

    // Detect tools from commands
    if (data.commands) {
      for (const cmd of data.commands) {
        const lowerCmd = cmd.toLowerCase();
        
        if (lowerCmd.includes('sqlmap')) fingerprint.tools.push('sqlmap');
        if (lowerCmd.includes('nmap')) fingerprint.tools.push('nmap');
        if (lowerCmd.includes('nikto')) fingerprint.tools.push('nikto');
        if (lowerCmd.includes('gobuster')) fingerprint.tools.push('gobuster');
        if (lowerCmd.includes('dirb')) fingerprint.tools.push('dirb');
        if (lowerCmd.includes('wfuzz')) fingerprint.tools.push('wfuzz');
        if (lowerCmd.includes('curl') || lowerCmd.includes('wget')) fingerprint.tools.push('http-client');
        if (lowerCmd.includes('nc ') || lowerCmd.includes('netcat')) fingerprint.tools.push('netcat');
        if (lowerCmd.includes('python') && lowerCmd.includes('-c')) fingerprint.tools.push('python-exploit');
        if (lowerCmd.includes('bash -i') || lowerCmd.includes('/bin/bash')) fingerprint.techniques.push('reverse-shell');
        if (lowerCmd.includes('chmod +x')) fingerprint.techniques.push('payload-execution');
        if (lowerCmd.includes('base64 -d')) fingerprint.techniques.push('encoded-payload');
      }
    }

    // Detect behavior profile
    fingerprint.behaviorProfile = this.classifyBehavior(fingerprint, data.commands || []);

    this.fingerprints.set(ip, fingerprint);
    return fingerprint;
  }

  private classifyBehavior(
    fingerprint: AttackerFingerprint,
    commands: string[]
  ): AttackerFingerprint['behaviorProfile'] {
    // Check for nation-state indicators
    if (fingerprint.geolocation?.asn?.includes('known-apt') || 
        commands.some(c => c.includes('advanced') || c.includes('custom'))) {
      return 'nation_state';
    }

    // Check for red team indicators
    if (commands.some(c => c.includes('scope') || c.includes('engagement') || c.includes('report'))) {
      return 'red_team';
    }

    // Check for competitor indicators
    if (fingerprint.geolocation?.isp?.includes('tech-company') ||
        commands.some(c => c.includes('api') && c.includes('doc'))) {
      return 'competitor';
    }

    // Check for script kiddie
    if (fingerprint.tools.length <= 1 && commands.length < 5) {
      return 'script_kiddie';
    }

    // Check for automated
    if (commands.length > 50 || fingerprint.tools.includes('masscan')) {
      return 'automated';
    }

    return 'unknown';
  }

  private lookupGeolocation(ip: string): AttackerFingerprint['geolocation'] {
    // Simulated geolocation lookup
    const mockData: Record<string, AttackerFingerprint['geolocation']> = {
      '185.220.101.42': { country: 'RU', city: 'Moscow', asn: 'AS12389', isp: 'Rostelecom' },
      '203.0.113.45': { country: 'CN', city: 'Beijing', asn: 'AS4134', isp: 'China Telecom' },
      '198.51.100.22': { country: 'US', city: 'Los Angeles', asn: 'AS14061', isp: 'DigitalOcean' }
    };

    return mockData[ip] || { country: 'Unknown', city: 'Unknown', asn: 'AS00000', isp: 'Unknown' };
  }

  private selectTaunt(profile: AttackerFingerprint['behaviorProfile']): string {
    const taunts = this.TAUNTS[profile];
    return taunts[Math.floor(Math.random() * taunts.length)];
  }

  private analyzeCredentialAttempt(
    sessionId: string,
    attempt: { username: string; password: string }
  ): void {
    const commonCreds = [
      { user: 'admin', pass: 'admin' },
      { user: 'root', pass: 'root' },
      { user: 'administrator', pass: 'password' },
      { user: 'user', pass: 'user' }
    ];

    const isCommon = commonCreds.some(c => 
      c.user === attempt.username && c.pass === attempt.password
    );

    if (isCommon) {
      this.log('warn', `Credential stuffing attempt in session ${sessionId}`, {
        username: attempt.username,
        password: '***REDACTED***'
      });
    }
  }

  private requestPayloadAnalysis(sessionId: string, payload: string): void {
    // Emit event for Payload Reverser Agent
    if (typeof window !== 'undefined') {
      window.dispatchEvent(new CustomEvent('agent:honeypot:payload', { 
        detail: { sessionId, payload }
      }));
    }
  }

  getReverseShellLure(token: string): { path: string; content: string } | null {
    const lure = this.REVERSE_SHELL_LURES[Math.floor(Math.random() * this.REVERSE_SHELL_LURES.length)];
    if (lure) {
      return {
        path: lure.path,
        content: lure.content.replace('{{TOKEN}}', token)
      };
    }
    return null;
  }

  generateBanRules(): string[] {
    const bannedIps: string[] = [];
    
    for (const [ip, fingerprint] of this.fingerprints) {
      if (fingerprint.behaviorProfile === 'nation_state' || 
          fingerprint.behaviorProfile === 'competitor') {
        bannedIps.push(ip);
      }
    }

    // Also ban IPs with multiple honeypot touches
    const ipHits = new Map<string, number>();
    for (const session of this.sessionHistory) {
      const current = ipHits.get(session.attackerIp) || 0;
      ipHits.set(session.attackerIp, current + 1);
    }

    for (const [ip, hits] of ipHits) {
      if (hits >= 3 && !bannedIps.includes(ip)) {
        bannedIps.push(ip);
      }
    }

    return bannedIps;
  }

  private cleanupOldSessions(): void {
    const cutoff = Date.now() - 3600000; // 1 hour
    
    for (const [id, session] of this.activeSessions) {
      const sessionTime = new Date(session.startTime).getTime();
      if (sessionTime < cutoff) {
        this.sessionHistory.push(session);
        this.activeSessions.delete(id);
      }
    }

    // Keep only last 10000 sessions in history
    if (this.sessionHistory.length > 10000) {
      this.sessionHistory = this.sessionHistory.slice(-10000);
    }

    this.log('info', `Session cleanup complete. Active: ${this.activeSessions.size}, History: ${this.sessionHistory.length}`);
  }

  private emitHoneypotHit(session: HoneypotSession): void {
    if (typeof window !== 'undefined') {
      window.dispatchEvent(new CustomEvent('agent:honeypot:hit', { 
        detail: session 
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
      nextRun: new Date(Date.now() + 300000).toISOString(),
      metrics: {
        activeSessions: this.activeSessions.size,
        totalSessions: this.sessionHistory.length + this.activeSessions.size,
        uniqueAttackers: this.fingerprints.size,
        honeypotEndpoints: this.honeypotEndpoints.length,
        banRecommendations: this.generateBanRules().length
      },
      logs: this.logs.slice(-50)
    };
  }

  getActiveSessions(): HoneypotSession[] {
    return Array.from(this.activeSessions.values());
  }

  getSessionHistory(): HoneypotSession[] {
    return this.sessionHistory;
  }

  getFingerprints(): Map<string, AttackerFingerprint> {
    return this.fingerprints;
  }

  exportToJSON(): string {
    return JSON.stringify({
      agent: this.getStatus(),
      activeSessions: Array.from(this.activeSessions.values()),
      recentHistory: this.sessionHistory.slice(-100),
      fingerprints: Array.from(this.fingerprints.entries()),
      banRules: this.generateBanRules()
    }, null, 2);
  }
}

export const honeypotWranglerAgent = new HoneypotWranglerAgent();
