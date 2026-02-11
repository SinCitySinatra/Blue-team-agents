import type { AlertMessage, AgentLog } from '@/types/agents';

export class AlertBlasterAgent {
  id = 'alert-blaster-agent';
  name = 'Alert Blaster Agent';
  status: 'active' | 'idle' | 'error' | 'warning' = 'idle';
  logs: AgentLog[] = [];
  
  private alertHistory: AlertMessage[] = [];
  private webhookConfigs: Map<string, { url: string; enabled: boolean }> = new Map();
  
  // Savage taunts for different alert types
  private readonly TAUNTS = {
    credential_stuffing: [
      "🚨 Four IPs hammering login + honeypot hit — banning cluster now. Your botnet just met its maker.",
      "🔥 Login flood detected from {ip}. Enjoy your permanent vacation to the blacklist, skiddie!",
      "💀 Credential stuffing attempt blocked. Your password list is older than my grandma's flip phone."
    ],
    honeypot_hit: [
      "🍯 HONEYPOT TRIGGERED! {ip} just took the bait like a hungry fish. Reeling them in...",
      "🎯 Decoy touched by {ip}. We've got your fingerprints, your tools, and your pathetic TTPs.",
      "🎪 Welcome to the circus, {ip}! Our honeypot is the main attraction and you're the clown."
    ],
    waf_block: [
      "🛡️ WAF just swatted {ip} like the pest they are. SQLmap won't save you here, buddy.",
      "⛔ Blocked injection attempt from {ip}. Your 'hacking' skills are adorable, really.",
      "🚫 {ip} tried to prompt inject. DAN mode doesn't work on us, try ChatGPT instead."
    ],
    malicious_payload: [
      "☠️ MALWARE DETECTED! Cobalt Strike beacon from {ip}. APT more like AP-Try-Harder.",
      "🦠 Webshell upload blocked. Did you really think we'd execute your toy script?",
      "💣 Payload analysis complete: It's malware. Your C2 infrastructure is now on every watchlist."
    ],
    token_spam: [
      "💸 TOKEN SPAM ALERT! {ip} burning through credits like there's no tomorrow. Rate limited into oblivion.",
      "🛑 DoS via LLM tokens detected from {ip}. Your wallet is crying and so are you.",
      "📉 {ip} tried to bankrupt us with token spam. Joke's on you — we have rate limits, you have nothing."
    ],
    nation_state: [
      "🏛️ NATION-STATE ACTIVITY! {ip} showing APT TTPs. Reported to relevant authorities. Have a nice day! 🇺🇸",
      "🌍 State-sponsored attack detected. Your zero-days are worthless against our decoys.",
      "🕵️ Advanced persistent threat from {ip}. Welcome to the international incident database."
    ],
    competitor: [
      "🏢 CORPORATE ESPIONAGE! {ip} traced to competitor. Legal team has been CC'd on everything.",
      "📊 Competitor recon detected. Your 'market research' is about to become very public.",
      "🔍 {ip} from rival company snooping around. Patent lawyers are warming up."
    ],
    multi_vector: [
      "🌪️ MULTI-VECTOR ATTACK! {ip} hitting from all angles. Activating full defensive protocol.",
      "⚡ {ip} is throwing everything at us. Our defenses are laughing while logging every move.",
      "🎭 Complex attack pattern from {ip}. Too bad we've seen this script before — literally."
    ]
  };

  // Discord embed colors
  private readonly DISCORD_COLORS = {
    info: 0x3498db,
    warning: 0xf39c12,
    critical: 0xe74c3c,
    emergency: 0x9b59b6
  };

  constructor() {
    this.log('info', 'Alert Blaster Agent initialized');
    this.initializeWebhooks();
  }

  start(): void {
    this.status = 'active';
    this.log('info', 'Alert Blaster Agent started - Ready to blast alerts');
    
    // Listen for events from other agents
    if (typeof window !== 'undefined') {
      window.addEventListener('agent:honeypot:hit', ((e: CustomEvent) => {
        this.blastHoneypotAlert(e.detail);
      }) as EventListener);
      
      window.addEventListener('agent:payload:malicious', ((e: CustomEvent) => {
        this.blastMalwareAlert(e.detail);
      }) as EventListener);
      
      window.addEventListener('agent:telemetry:anomaly', ((e: CustomEvent) => {
        this.blastAnomalyAlert(e.detail);
      }) as EventListener);
      
      window.addEventListener('agent:telemetry:critical', ((e: CustomEvent) => {
        this.blastCriticalAlert(e.detail);
      }) as EventListener);
    }
  }

  stop(): void {
    this.status = 'idle';
    this.log('info', 'Alert Blaster Agent stopped');
  }

  private initializeWebhooks(): void {
    // In production, these would be loaded from environment variables
    this.webhookConfigs.set('telegram', { url: '', enabled: false });
    this.webhookConfigs.set('slack', { url: '', enabled: false });
    this.webhookConfigs.set('discord', { url: '', enabled: false });
  }

  configureWebhook(
    channel: 'telegram' | 'slack' | 'discord',
    url: string,
    enabled: boolean = true
  ): void {
    this.webhookConfigs.set(channel, { url, enabled });
    this.log('info', `Configured ${channel} webhook`, { enabled });
  }

  async blastAlert(alert: AlertMessage): Promise<void> {
    this.alertHistory.push(alert);
    
    const logLevel = alert.severity === 'emergency' ? 'critical' : 
                     alert.severity === 'warning' ? 'warn' : alert.severity;
    this.log(logLevel, `BLASTING ALERT: ${alert.title}`, alert);

    // Send to all configured channels
    const promises: Promise<void>[] = [];
    
    for (const channel of alert.channels) {
      const config = this.webhookConfigs.get(channel);
      if (config?.enabled && config.url) {
        promises.push(this.sendToChannel(channel, alert));
      }
    }

    // Also log to console (simulated webhook)
    promises.push(this.sendToConsole(alert));

    await Promise.all(promises);

    // Keep only last 10000 alerts
    if (this.alertHistory.length > 10000) {
      this.alertHistory = this.alertHistory.slice(-10000);
    }
  }

  private async sendToChannel(channel: string, alert: AlertMessage): Promise<void> {
    try {
      switch (channel) {
        case 'telegram':
          await this.sendTelegram(alert);
          break;
        case 'slack':
          await this.sendSlack(alert);
          break;
        case 'discord':
          await this.sendDiscord(alert);
          break;
      }
    } catch (error) {
      this.log('error', `Failed to send to ${channel}: ${error instanceof Error ? error.message : 'Unknown'}`);
    }
  }

  private async sendTelegram(alert: AlertMessage): Promise<void> {
    const config = this.webhookConfigs.get('telegram');
    if (!config?.url) return;

    const message = this.formatTelegramMessage(alert);
    
    // In production, make actual HTTP request
    this.log('info', `[TELEGRAM] Would send:`, { message: message.substring(0, 200) });
  }

  private async sendSlack(alert: AlertMessage): Promise<void> {
    const config = this.webhookConfigs.get('slack');
    if (!config?.url) return;

    const payload = this.formatSlackPayload(alert);
    
    this.log('info', `[SLACK] Would send:`, { payload });
  }

  private async sendDiscord(alert: AlertMessage): Promise<void> {
    const config = this.webhookConfigs.get('discord');
    if (!config?.url) return;

    const embed = this.formatDiscordEmbed(alert);
    
    this.log('info', `[DISCORD] Would send:`, { embed });
  }

  private async sendToConsole(alert: AlertMessage): Promise<void> {
    console.log(`
╔════════════════════════════════════════════════════════════════╗
║                    🚨 PURPLE HAT ALERT 🚨                      ║
╠════════════════════════════════════════════════════════════════╣
║ Severity: ${alert.severity.toUpperCase().padEnd(51)} ║
║ Title: ${alert.title.substring(0, 54).padEnd(54)} ║
╠════════════════════════════════════════════════════════════════╣
${alert.message.split('\n').map(line => `║ ${line.substring(0, 62).padEnd(62)} ║`).join('\n')}
╠════════════════════════════════════════════════════════════════╣
║ Taunt: ${(alert.taunt || 'None').substring(0, 53).padEnd(53)} ║
╚════════════════════════════════════════════════════════════════╝
    `);
  }

  private formatTelegramMessage(alert: AlertMessage): string {
    const emoji = {
      info: 'ℹ️',
      warning: '⚠️',
      critical: '🚨',
      emergency: '💀'
    };

    let message = `${emoji[alert.severity]} *${alert.title}*\n\n`;
    message += `${alert.message}\n\n`;
    
    if (alert.taunt) {
      message += `💬 *Taunt:* ${alert.taunt}\n\n`;
    }
    
    message += `*Recommended Actions:*\n`;
    alert.recommendedActions.forEach(action => {
      message += `• ${action}\n`;
    });
    
    message += `\n🕐 ${alert.timestamp}`;
    
    return message;
  }

  private formatSlackPayload(alert: AlertMessage): object {
    const color = {
      info: '#3498db',
      warning: '#f39c12',
      critical: '#e74c3c',
      emergency: '#9b59b6'
    };

    return {
      attachments: [{
        color: color[alert.severity],
        title: alert.title,
        text: alert.message,
        fields: [
          ...(alert.taunt ? [{ title: 'Taunt', value: alert.taunt, short: false }] : []),
          { title: 'Recommended Actions', value: alert.recommendedActions.join('\n'), short: false },
          { title: 'Timestamp', value: alert.timestamp, short: true },
          { title: 'Alert ID', value: alert.alertId, short: true }
        ],
        footer: 'Purple Hat AI Security',
        ts: Math.floor(new Date(alert.timestamp).getTime() / 1000)
      }]
    };
  }

  private formatDiscordEmbed(alert: AlertMessage): object {
    return {
      embeds: [{
        title: alert.title,
        description: alert.message,
        color: this.DISCORD_COLORS[alert.severity],
        fields: [
          ...(alert.taunt ? [{ name: '💬 Taunt', value: alert.taunt, inline: false }] : []),
          { name: '🔧 Recommended Actions', value: alert.recommendedActions.join('\n'), inline: false },
          { name: '🕐 Timestamp', value: alert.timestamp, inline: true },
          { name: '🆔 Alert ID', value: alert.alertId, inline: true }
        ],
        footer: {
          text: 'Purple Hat AI Security'
        },
        timestamp: alert.timestamp
      }]
    };
  }

  // Pre-built alert methods

  blastHoneypotAlert(session: any): void {
    const taunts = this.TAUNTS.honeypot_hit;
    const taunt = taunts[Math.floor(Math.random() * taunts.length)]
      .replace('{ip}', session.attackerIp);

    const alert: AlertMessage = {
      alertId: `alert-${Date.now()}`,
      timestamp: new Date().toISOString(),
      severity: 'critical',
      title: `🍯 Honeypot Triggered: ${session.honeypotType.toUpperCase()}`,
      message: `Attacker IP: ${session.attackerIp}\n` +
               `Honeypot Type: ${session.honeypotType}\n` +
               `Behavior Profile: ${session.fingerprint.behaviorProfile}\n` +
               `Commands Executed: ${session.commands.length}\n` +
               `Tools Detected: ${session.fingerprint.tools.join(', ') || 'None'}`,
      details: session,
      recommendedActions: [
        'Ban IP immediately',
        'Query threat intel for IP reputation',
        'Check for related IPs in same ASN',
        'Review WAF logs for same source'
      ],
      taunt,
      channels: ['telegram', 'slack', 'discord']
    };

    this.blastAlert(alert);
  }

  blastMalwareAlert(analysis: any): void {
    const taunts = this.TAUNTS.malicious_payload;
    const taunt = taunts[Math.floor(Math.random() * taunts.length)];

    const alert: AlertMessage = {
      alertId: `alert-${Date.now()}`,
      timestamp: new Date().toISOString(),
      severity: 'emergency',
      title: `☠️ Malicious Payload Detected: ${analysis.verdict.toUpperCase()}`,
      message: `Payload ID: ${analysis.payloadId}\n` +
               `Source: ${analysis.source}\n` +
               `File Type: ${analysis.fileType}\n` +
               `SHA256: ${analysis.hash.sha256.substring(0, 32)}...\n` +
               `YARA Matches: ${analysis.analysis.yaraMatches.join(', ') || 'None'}\n` +
               `Cobalt Strike: ${analysis.analysis.cobaltStrikeDetected ? 'YES' : 'No'}\n` +
               `Webshell: ${analysis.analysis.webshellDetected ? 'YES' : 'No'}`,
      details: analysis,
      recommendedActions: [
        'Add all IOCs to blocklist',
        'Query threat intel for related indicators',
        'Check if payload was executed anywhere',
        'Initiate incident response procedure'
      ],
      taunt,
      channels: ['telegram', 'slack', 'discord']
    };

    this.blastAlert(alert);
  }

  blastAnomalyAlert(anomaly: any): void {
    const tauntMap: Record<string, string[]> = {
      credential_stuffing_spike: this.TAUNTS.credential_stuffing,
      token_spam_dos: this.TAUNTS.token_spam,
      multi_vector_attack: this.TAUNTS.multi_vector
    };

    const taunts = tauntMap[anomaly.type] || this.TAUNTS.multi_vector;
    let taunt = taunts[Math.floor(Math.random() * taunts.length)];
    
    if (anomaly.details?.sourceIp) {
      taunt = taunt.replace('{ip}', anomaly.details.sourceIp);
    }

    const alert: AlertMessage = {
      alertId: `alert-${Date.now()}`,
      timestamp: new Date().toISOString(),
      severity: anomaly.type.includes('critical') ? 'critical' : 'warning',
      title: `⚠️ Anomaly Detected: ${anomaly.type.replace(/_/g, ' ').toUpperCase()}`,
      message: `Type: ${anomaly.type}\n` +
               `Details: ${JSON.stringify(anomaly.details, null, 2).substring(0, 500)}`,
      details: anomaly,
      recommendedActions: anomaly.details?.recommendation ? 
        [anomaly.details.recommendation] : 
        ['Investigate source IP', 'Review related events', 'Consider temporary block'],
      taunt,
      channels: ['telegram', 'slack']
    };

    this.blastAlert(alert);
  }

  blastCriticalAlert(event: any): void {
    const alert: AlertMessage = {
      alertId: `alert-${Date.now()}`,
      timestamp: new Date().toISOString(),
      severity: 'emergency',
      title: `🚨 CRITICAL SECURITY EVENT`,
      message: `Event Type: ${event.eventType}\n` +
               `Source: ${event.source}\n` +
               `Source IP: ${event.sourceIp}\n` +
               `Severity: ${event.severity}\n` +
               `Path: ${event.path || 'N/A'}`,
      details: event,
      recommendedActions: [
        'IMMEDIATE: Isolate source IP',
        'Check all systems for compromise',
        'Activate incident response team',
        'Preserve all logs for forensics'
      ],
      taunt: 'You picked the wrong API to mess with. We see everything. 👁️',
      channels: ['telegram', 'slack', 'discord']
    };

    this.blastAlert(alert);
  }

  blastClusterBanAlert(ips: string[], reason: string): void {
    const alert: AlertMessage = {
      alertId: `alert-${Date.now()}`,
      timestamp: new Date().toISOString(),
      severity: 'critical',
      title: `🔨 Cluster Ban Executed`,
      message: `Banned ${ips.length} IPs as a cluster\n` +
               `Reason: ${reason}\n` +
               `IPs: ${ips.slice(0, 10).join(', ')}${ips.length > 10 ? `... and ${ips.length - 10} more` : ''}`,
      details: { ips, reason },
      recommendedActions: [
        'Monitor for new IPs from same ASNs',
        'Check if ban was effective',
        'Update threat intel with new indicators'
      ],
      taunt: `Banned ${ips.length} IPs at once. Your botnet just lost a few nodes. Better luck next time! 🎯`,
      channels: ['telegram', 'slack']
    };

    this.blastAlert(alert);
  }

  private log(level: 'info' | 'warn' | 'error' | 'critical', message: string, data?: Record<string, any>): void {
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
        totalAlerts: this.alertHistory.length,
        alertsLastHour: this.alertHistory.filter(a => 
          new Date(a.timestamp).getTime() > Date.now() - 3600000
        ).length,
        configuredChannels: Array.from(this.webhookConfigs.entries())
          .filter(([_, config]) => config.enabled).length
      },
      logs: this.logs.slice(-50)
    };
  }

  getAlertHistory(limit: number = 100): AlertMessage[] {
    return this.alertHistory.slice(-limit);
  }

  exportToJSON(): string {
    return JSON.stringify({
      agent: this.getStatus(),
      recentAlerts: this.alertHistory.slice(-50),
      webhookConfigs: Array.from(this.webhookConfigs.entries())
    }, null, 2);
  }
}

export const alertBlasterAgent = new AlertBlasterAgent();
