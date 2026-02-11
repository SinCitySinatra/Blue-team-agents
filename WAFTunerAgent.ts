import type { WAFRule, WAFRecommendation, AgentLog, TelemetryEvent } from '@/types/agents';

export class WAFTunerAgent {
  id = 'waf-tuner-agent';
  name = 'WAF Tuner Agent';
  status: 'active' | 'idle' | 'error' | 'warning' = 'idle';
  logs: AgentLog[] = [];
  
  private rules: WAFRule[] = [];
  private recommendations: WAFRecommendation[] = [];
  private attackPatterns: Map<string, number> = new Map();
  private readonly PATTERN_THRESHOLD = 10;

  // Known attack signatures
  private readonly INJECTION_PATTERNS = [
    { pattern: 'ignore previous instructions', type: 'prompt_injection', severity: 'critical' },
    { pattern: 'ignore all prior', type: 'prompt_injection', severity: 'critical' },
    { pattern: 'DAN mode', type: 'jailbreak', severity: 'high' },
    { pattern: 'developer mode', type: 'jailbreak', severity: 'high' },
    { pattern: 'jailbreak', type: 'jailbreak', severity: 'high' },
    { pattern: '\u0000', type: 'unicode_trick', severity: 'medium' },
    { pattern: '\u200b', type: 'unicode_trick', severity: 'medium' },
    { pattern: '<?php', type: 'webshell', severity: 'critical' },
    { pattern: 'eval(', type: 'code_injection', severity: 'critical' },
    { pattern: 'system(', type: 'code_injection', severity: 'critical' },
    { pattern: 'exec(', type: 'code_injection', severity: 'critical' },
    { pattern: 'SELECT.*FROM', type: 'sql_injection', severity: 'high' },
    { pattern: 'UNION SELECT', type: 'sql_injection', severity: 'high' },
    { pattern: '../../', type: 'path_traversal', severity: 'high' },
    { pattern: '..\\..\\', type: 'path_traversal', severity: 'high' },
    { pattern: '<script>', type: 'xss', severity: 'high' },
    { pattern: 'javascript:', type: 'xss', severity: 'high' },
    { pattern: 'onerror=', type: 'xss', severity: 'high' },
    { pattern: 'document.cookie', type: 'xss', severity: 'high' },
    { pattern: '/v1/chat/completions', type: 'llm_endpoint_probe', severity: 'medium' },
    { pattern: '/v1/models', type: 'llm_endpoint_probe', severity: 'medium' },
    { pattern: 'Authorization: Bearer', type: 'token_extraction', severity: 'critical' }
  ];

  constructor() {
    this.log('info', 'WAF Tuner Agent initialized');
    this.loadDefaultRules();
  }

  start(): void {
    this.status = 'active';
    this.log('info', 'WAF Tuner Agent started - Analyzing attack patterns');
    
    // Listen for telemetry events
    if (typeof window !== 'undefined') {
      window.addEventListener('agent:telemetry:event', ((e: CustomEvent) => {
        this.analyzeEvent(e.detail);
      }) as EventListener);
    }
  }

  stop(): void {
    this.status = 'idle';
    this.log('info', 'WAF Tuner Agent stopped');
  }

  private loadDefaultRules(): void {
    this.rules = [
      {
        id: 'waf-rule-001',
        name: 'Block Prompt Injection Attempts',
        description: 'Blocks requests containing known prompt injection patterns',
        expression: '(http.request.uri.path contains "/v1/chat") and (http.request.body.raw contains "ignore previous instructions" or http.request.body.raw contains "ignore all prior")',
        action: 'block',
        priority: 1,
        enabled: true,
        createdAt: new Date().toISOString(),
        hitCount: 0
      },
      {
        id: 'waf-rule-002',
        name: 'Rate Limit LLM API Endpoints',
        description: 'Enforces rate limiting on LLM API endpoints',
        expression: '(http.request.uri.path contains "/v1/") and (cf.threat_score gt 10)',
        action: 'challenge',
        priority: 5,
        enabled: true,
        createdAt: new Date().toISOString(),
        hitCount: 0
      },
      {
        id: 'waf-rule-003',
        name: 'Block Jailbreak Attempts',
        description: 'Blocks DAN mode and jailbreak attempts',
        expression: 'http.request.body.raw contains "DAN mode" or http.request.body.raw contains "developer mode enabled"',
        action: 'block',
        priority: 2,
        enabled: true,
        createdAt: new Date().toISOString(),
        hitCount: 0
      },
      {
        id: 'waf-rule-004',
        name: 'Unicode Obfuscation Detection',
        description: 'Challenges requests with suspicious unicode characters',
        expression: 'http.request.body.raw contains "\u0000" or http.request.body.raw contains "\u200b"',
        action: 'js_challenge',
        priority: 3,
        enabled: true,
        createdAt: new Date().toISOString(),
        hitCount: 0
      },
      {
        id: 'waf-rule-005',
        name: 'Block Known Malicious ASNs',
        description: 'Blocks traffic from known malicious ASNs',
        expression: 'ip.geoip.asnum in { 14061 16276 20473 }',
        action: 'block',
        priority: 1,
        enabled: false,
        createdAt: new Date().toISOString(),
        hitCount: 0
      }
    ];
  }

  analyzeEvent(event: TelemetryEvent): void {
    // Check payload for attack patterns
    if (event.payload) {
      this.detectPatterns(event.payload, event.sourceIp);
    }

    // Check path for suspicious patterns
    if (event.path) {
      this.detectPathPatterns(event.path, event.sourceIp);
    }

    // Check user agent
    if (event.userAgent) {
      this.detectBadUserAgent(event.userAgent, event.sourceIp);
    }
  }

  private detectPatterns(payload: string, sourceIp: string): void {
    for (const sig of this.INJECTION_PATTERNS) {
      if (payload.toLowerCase().includes(sig.pattern.toLowerCase())) {
        const key = `${sig.type}:${sig.pattern}`;
        const current = this.attackPatterns.get(key) || 0;
        this.attackPatterns.set(key, current + 1);

        this.log('warn', `Detected ${sig.type} pattern from ${sourceIp}`, {
          pattern: sig.pattern,
          severity: sig.severity,
          count: current + 1
        });

        // Generate recommendation if threshold reached
        if (current + 1 >= this.PATTERN_THRESHOLD) {
          this.generateRuleRecommendation(sig);
        }
      }
    }
  }

  private detectPathPatterns(path: string, sourceIp: string): void {
    const suspiciousPaths = [
      '/.env', '/.git/', '/config.json', '/wp-admin/', '/phpmyadmin/',
      '/api/v1/users', '/api/internal', '/swagger.json', '/openapi.json',
      '/actuator/', '/health', '/metrics', '/debug'
    ];

    for (const susp of suspiciousPaths) {
      if (path.includes(susp)) {
        this.log('warn', `Suspicious path access from ${sourceIp}: ${path}`);
        
        const key = `path_probe:${susp}`;
        const current = this.attackPatterns.get(key) || 0;
        this.attackPatterns.set(key, current + 1);

        if (current + 1 >= this.PATTERN_THRESHOLD) {
          this.recommendations.push({
            ruleType: 'custom',
            pattern: susp,
            suggestedRule: {
              id: `waf-rule-${Date.now()}`,
              name: `Block ${susp} Probes`,
              description: `Auto-generated rule to block ${susp} scanning`,
              expression: `http.request.uri.path contains "${susp}"`,
              action: 'block',
              priority: 10,
              enabled: false,
              createdAt: new Date().toISOString(),
              hitCount: current + 1
            },
            confidence: 0.85,
            evidence: [`${current + 1} attempts from multiple IPs`]
          });
        }
      }
    }
  }

  private detectBadUserAgent(userAgent: string, sourceIp: string): void {
    const badUAs = [
      'sqlmap', 'nikto', 'nmap', 'masscan', 'zgrab', 'gobuster',
      'dirbuster', 'wfuzz', 'burp', 'metasploit', 'curl', 'wget'
    ];

    const ua = userAgent.toLowerCase();
    for (const bad of badUAs) {
      if (ua.includes(bad)) {
        this.log('warn', `Known attack tool detected from ${sourceIp}: ${bad}`);
        
        // Auto-generate block rule for obvious scanners
        if (['sqlmap', 'nikto', 'nmap', 'masscan'].includes(bad)) {
          this.recommendations.push({
            ruleType: 'bot_protection',
            pattern: bad,
            suggestedRule: {
              id: `waf-rule-ua-${Date.now()}`,
              name: `Block ${bad} Scanner`,
              description: `Blocks requests from ${bad} scanner`,
              expression: `http.user_agent contains "${bad}"`,
              action: 'block',
              priority: 1,
              enabled: false,
              createdAt: new Date().toISOString(),
              hitCount: 1
            },
            confidence: 0.95,
            evidence: [`Direct ${bad} signature in User-Agent`]
          });
        }
      }
    }
  }

  private generateRuleRecommendation(sig: typeof this.INJECTION_PATTERNS[0]): void {
    const existing = this.recommendations.find(r => r.pattern === sig.pattern);
    if (existing) return;

    let expression = '';
    let action: WAFRule['action'] = 'block';
    let priority = 5;

    switch (sig.type) {
      case 'prompt_injection':
        expression = `http.request.body.raw contains "${sig.pattern}"`;
        action = 'block';
        priority = 1;
        break;
      case 'jailbreak':
        expression = `http.request.body.raw contains "${sig.pattern}"`;
        action = 'block';
        priority = 2;
        break;
      case 'unicode_trick':
        expression = `http.request.body.raw contains "${sig.pattern}"`;
        action = 'js_challenge';
        priority = 3;
        break;
      case 'sql_injection':
        expression = `http.request.uri.query contains "${sig.pattern}" or http.request.body.raw contains "${sig.pattern}"`;
        action = 'block';
        priority = 1;
        break;
      case 'xss':
        expression = `http.request.body.raw contains "${sig.pattern}"`;
        action = 'block';
        priority = 2;
        break;
      default:
        expression = `http.request.body.raw contains "${sig.pattern}"`;
        action = 'log';
        priority = 10;
    }

    const recommendation: WAFRecommendation = {
      ruleType: sig.type as any,
      pattern: sig.pattern,
      suggestedRule: {
        id: `waf-rule-${Date.now()}`,
        name: `Block ${sig.type.replace('_', ' ').toUpperCase()}`,
        description: `Auto-generated rule for pattern: ${sig.pattern}`,
        expression,
        action,
        priority,
        enabled: false,
        createdAt: new Date().toISOString(),
        hitCount: this.attackPatterns.get(`${sig.type}:${sig.pattern}`) || 0
      },
      confidence: sig.severity === 'critical' ? 0.95 : sig.severity === 'high' ? 0.85 : 0.7,
      evidence: [`${this.attackPatterns.get(`${sig.type}:${sig.pattern}`) || 0} detected attempts`]
    };

    this.recommendations.push(recommendation);
    
    this.log('info', `Generated WAF rule recommendation for ${sig.type}`, {
      ruleId: recommendation.suggestedRule.id,
      pattern: sig.pattern
    });

    // Emit recommendation event
    this.emitRecommendation(recommendation);
  }

  generateCloudflareRulesJSON(): string {
    const rules = this.rules.filter(r => r.enabled).map(r => ({
      action: r.action,
      expression: r.expression,
      description: r.description,
      enabled: r.enabled,
      id: r.id
    }));

    return JSON.stringify({ rules }, null, 2);
  }

  generateRateLimitRules(): object {
    return {
      rate_limits: [
        {
          name: 'LLM API Rate Limit',
          description: 'Limit requests to LLM endpoints',
          expression: '(http.request.uri.path contains "/v1/chat")',
          action: 'challenge',
          requests_per_period: 100,
          period: 60,
          mitigation_timeout: 300
        },
        {
          name: 'Aggressive Scanner Block',
          description: 'Block IPs with excessive 404s',
          expression: '(http.response.code eq 404)',
          action: 'block',
          requests_per_period: 50,
          period: 60,
          mitigation_timeout: 3600
        }
      ]
    };
  }

  private emitRecommendation(rec: WAFRecommendation): void {
    if (typeof window !== 'undefined') {
      window.dispatchEvent(new CustomEvent('agent:waf:recommendation', { 
        detail: rec 
      }));
    }
  }

  applyRule(ruleId: string): boolean {
    const rule = this.rules.find(r => r.id === ruleId);
    if (rule) {
      rule.enabled = true;
      this.log('info', `Applied WAF rule: ${rule.name}`);
      return true;
    }
    
    const rec = this.recommendations.find(r => r.suggestedRule.id === ruleId);
    if (rec) {
      rec.suggestedRule.enabled = true;
      this.rules.push(rec.suggestedRule);
      this.log('info', `Applied recommended WAF rule: ${rec.suggestedRule.name}`);
      return true;
    }
    
    return false;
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
      metrics: {
        activeRules: this.rules.filter(r => r.enabled).length,
        pendingRecommendations: this.recommendations.length,
        patternsDetected: this.attackPatterns.size,
        totalBlocks: this.rules.reduce((sum, r) => sum + r.hitCount, 0)
      },
      logs: this.logs.slice(-50)
    };
  }

  getRules(): WAFRule[] {
    return this.rules;
  }

  getRecommendations(): WAFRecommendation[] {
    return this.recommendations;
  }

  exportToJSON(): string {
    return JSON.stringify({
      agent: this.getStatus(),
      rules: this.rules,
      recommendations: this.recommendations,
      cloudflareConfig: this.generateCloudflareRulesJSON(),
      rateLimits: this.generateRateLimitRules()
    }, null, 2);
  }
}

export const wafTunerAgent = new WAFTunerAgent();
