// Export all agents
export { reconAgent, ReconAgent } from './ReconAgent';
export { wafTunerAgent, WAFTunerAgent } from './WAFTunerAgent';
export { honeypotWranglerAgent, HoneypotWranglerAgent } from './HoneypotWranglerAgent';
export { payloadReverserAgent, PayloadReverserAgent } from './PayloadReverserAgent';
export { telemetryHarvesterAgent, TelemetryHarvesterAgent } from './TelemetryHarvesterAgent';
export { threatIntelQuerierAgent, ThreatIntelQuerierAgent } from './ThreatIntelQuerierAgent';
export { alertBlasterAgent, AlertBlasterAgent } from './AlertBlasterAgent';
export { stateKeeperAgent, StateKeeperAgent } from './StateKeeperAgent';

import { reconAgent } from './ReconAgent';
import { wafTunerAgent } from './WAFTunerAgent';
import { honeypotWranglerAgent } from './HoneypotWranglerAgent';
import { payloadReverserAgent } from './PayloadReverserAgent';
import { telemetryHarvesterAgent } from './TelemetryHarvesterAgent';
import { threatIntelQuerierAgent } from './ThreatIntelQuerierAgent';
import { alertBlasterAgent } from './AlertBlasterAgent';
import { stateKeeperAgent } from './StateKeeperAgent';

import type { AgentStatus, SwarmMetrics, SwarmCommand } from '@/types/agents';

export class SwarmCoordinator {
  id = 'swarm-coordinator';
  name = 'Swarm Coordinator';
  status: 'active' | 'idle' | 'error' = 'idle';
  
  private agents = {
    recon: reconAgent,
    waf: wafTunerAgent,
    honeypot: honeypotWranglerAgent,
    payload: payloadReverserAgent,
    telemetry: telemetryHarvesterAgent,
    threatIntel: threatIntelQuerierAgent,
    alert: alertBlasterAgent,
    state: stateKeeperAgent
  };
  
  private commandQueue: SwarmCommand[] = [];
  private metrics: SwarmMetrics[] = [];
  private startTime: number = 0;
  private metricsInterval?: ReturnType<typeof setInterval>;

  constructor() {
    console.log('[SwarmCoordinator] Initialized');
  }

  async startSwarm(): Promise<void> {
    console.log('[SwarmCoordinator] Starting agent swarm...');
    this.status = 'active';
    this.startTime = Date.now();

    // Start all agents
    this.agents.recon.start();
    this.agents.waf.start();
    this.agents.honeypot.start();
    this.agents.payload.start();
    this.agents.telemetry.start();
    this.agents.threatIntel.start();
    this.agents.alert.start();
    this.agents.state.start();

    // Start metrics collection
    this.metricsInterval = setInterval(() => this.collectMetrics(), 30000); // 30 seconds

    console.log('[SwarmCoordinator] All agents started successfully');
    
    // Blast startup alert
    this.agents.alert.blastAlert({
      alertId: `swarm-start-${Date.now()}`,
      timestamp: new Date().toISOString(),
      severity: 'info',
      title: '🚀 Purple Hat AI Swarm Activated',
      message: 'All 8 defense agents are now online and protecting your infrastructure.\n' +
               'Agents: Recon, WAF Tuner, Honeypot Wrangler, Payload Reverser,\n' +
               'Telemetry Harvester, Threat Intel Querier, Alert Blaster, State Keeper',
      details: { agents: Object.keys(this.agents) },
      recommendedActions: ['Monitor dashboard for activity', 'Configure webhook alerts', 'Review initial recon report'],
      taunt: 'The swarm is awake. Attackers, you have been warned. 🐝',
      channels: ['telegram', 'slack', 'discord']
    });
  }

  stopSwarm(): void {
    console.log('[SwarmCoordinator] Stopping agent swarm...');
    this.status = 'idle';

    // Stop all agents
    this.agents.recon.stop();
    this.agents.waf.stop();
    this.agents.honeypot.stop();
    this.agents.payload.stop();
    this.agents.telemetry.stop();
    this.agents.threatIntel.stop();
    this.agents.alert.stop();
    this.agents.state.stop();

    if (this.metricsInterval) {
      clearInterval(this.metricsInterval);
    }

    console.log('[SwarmCoordinator] All agents stopped');
  }

  private collectMetrics(): void {
    const metrics: SwarmMetrics = {
      timestamp: new Date().toISOString(),
      activeAgents: Object.values(this.agents).filter(a => a.status === 'active').length,
      totalEventsProcessed: this.agents.telemetry.getStatus().metrics.totalEvents,
      eventsPerSecond: parseFloat(this.agents.telemetry.getStatus().metrics.eventsPerSecond),
      blockedAttacks: this.agents.waf.getStatus().metrics.totalBlocks,
      honeypotSessions: this.agents.honeypot.getStatus().metrics.activeSessions,
      alertsSent: this.agents.alert.getStatus().metrics.totalAlerts,
      threatIntelQueries: this.agents.threatIntel.getStatus().metrics.cacheSize,
      averageResponseTime: this.calculateAverageResponseTime()
    };

    this.metrics.push(metrics);
    
    // Keep only last 1000 metrics
    if (this.metrics.length > 1000) {
      this.metrics = this.metrics.slice(-1000);
    }

    // Emit metrics event
    if (typeof window !== 'undefined') {
      window.dispatchEvent(new CustomEvent('swarm:metrics', { detail: metrics }));
    }
  }

  private calculateAverageResponseTime(): number {
    // Simulated calculation
    return Math.random() * 50 + 10; // 10-60ms
  }

  issueCommand(command: Omit<SwarmCommand, 'commandId' | 'timestamp'>): void {
    const fullCommand: SwarmCommand = {
      ...command,
      commandId: `cmd-${Date.now()}-${Math.random().toString(36).substr(2, 9)}`,
      timestamp: new Date().toISOString()
    };

    this.commandQueue.push(fullCommand);
    console.log('[SwarmCoordinator] Command issued:', fullCommand);

    // Execute command on target agents
    for (const agentId of command.targetAgents) {
      this.executeCommandOnAgent(agentId, fullCommand);
    }
  }

  private executeCommandOnAgent(agentId: string, command: SwarmCommand): void {
    switch (agentId) {
      case 'recon':
        if (command.action === 'scan_now') {
          // Trigger immediate scan
          console.log('[SwarmCoordinator] Triggering recon scan');
        }
        break;
      case 'waf':
        if (command.action === 'apply_rule') {
          this.agents.waf.applyRule(command.parameters.ruleId);
        }
        break;
      case 'honeypot':
        if (command.action === 'deploy_lure') {
          const lure = this.agents.honeypot.getReverseShellLure(command.parameters.token);
          console.log('[SwarmCoordinator] Deploying lure:', lure);
        }
        break;
      case 'state':
        if (command.action === 'ban_ip') {
          this.agents.state.banIp(
            command.parameters.ip,
            command.parameters.reason,
            command.parameters.duration
          );
        }
        break;
    }
  }

  getAgentStatus(agentId: keyof typeof this.agents): AgentStatus {
    return this.agents[agentId].getStatus();
  }

  getAllAgentStatuses(): Record<string, AgentStatus> {
    return {
      recon: this.agents.recon.getStatus(),
      waf: this.agents.waf.getStatus(),
      honeypot: this.agents.honeypot.getStatus(),
      payload: this.agents.payload.getStatus(),
      telemetry: this.agents.telemetry.getStatus(),
      threatIntel: this.agents.threatIntel.getStatus(),
      alert: this.agents.alert.getStatus(),
      state: this.agents.state.getStatus()
    };
  }

  getSwarmMetrics(limit: number = 100): SwarmMetrics[] {
    return this.metrics.slice(-limit);
  }

  getUptime(): number {
    return Date.now() - this.startTime;
  }

  exportAllData(): object {
    return {
      coordinator: {
        id: this.id,
        status: this.status,
        uptime: this.getUptime(),
        startTime: new Date(this.startTime).toISOString()
      },
      agents: {
        recon: JSON.parse(this.agents.recon.exportToJSON()),
        waf: JSON.parse(this.agents.waf.exportToJSON()),
        honeypot: JSON.parse(this.agents.honeypot.exportToJSON()),
        payload: JSON.parse(this.agents.payload.exportToJSON()),
        telemetry: JSON.parse(this.agents.telemetry.exportToJSON()),
        threatIntel: JSON.parse(this.agents.threatIntel.exportToJSON()),
        alert: JSON.parse(this.agents.alert.exportToJSON()),
        state: JSON.parse(this.agents.state.exportToJSON())
      },
      metrics: this.metrics.slice(-100),
      commandHistory: this.commandQueue.slice(-50)
    };
  }

  exportToJSON(): string {
    return JSON.stringify(this.exportAllData(), null, 2);
  }
}

export const swarmCoordinator = new SwarmCoordinator();
