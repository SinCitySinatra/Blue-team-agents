import { useState, useEffect, useCallback } from 'react';
import { Card, CardHeader, CardTitle, CardContent } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { ScrollArea } from '@/components/ui/scroll-area';
import { Separator } from '@/components/ui/separator';
import { 
  Shield, 
  Activity, 
  AlertTriangle, 
  Bug, 
  Search, 
  Server, 
  Brain,
  Play,
  Square,
  Download,
  RefreshCw,
  Terminal,
  Globe,
  Lock,
  Zap
} from 'lucide-react';
import { AgentCard } from './AgentCard';
import { swarmCoordinator } from '@/agents';
import type { AgentStatus, SwarmMetrics } from '@/types/agents';

export function SwarmDashboard() {
  const [isRunning, setIsRunning] = useState(false);
  const [agentStatuses, setAgentStatuses] = useState<Record<string, AgentStatus>>({});
  const [metrics, setMetrics] = useState<SwarmMetrics[]>([]);
  const [activeAlerts, setActiveAlerts] = useState<Array<{ id: string; message: string; severity: string; time: string }>>([]);
  const [selectedTab, setSelectedTab] = useState('overview');

  // Update agent statuses
  const updateStatuses = useCallback(() => {
    if (isRunning) {
      setAgentStatuses(swarmCoordinator.getAllAgentStatuses());
    }
  }, [isRunning]);

  // Start/stop swarm
  const toggleSwarm = async () => {
    if (isRunning) {
      swarmCoordinator.stopSwarm();
      setIsRunning(false);
    } else {
      await swarmCoordinator.startSwarm();
      setIsRunning(true);
    }
  };

  // Export data
  const exportData = () => {
    const data = swarmCoordinator.exportToJSON();
    const blob = new Blob([data], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `purple-hat-export-${new Date().toISOString()}.json`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  // Listen for events
  useEffect(() => {
    const handleMetrics = (e: CustomEvent) => {
      setMetrics(prev => [...prev.slice(-100), e.detail]);
    };

    const handleAlert = (e: CustomEvent) => {
      const alert = e.detail;
      setActiveAlerts(prev => [{
        id: alert.alertId,
        message: alert.title,
        severity: alert.severity,
        time: alert.timestamp
      }, ...prev].slice(0, 50));
    };

    window.addEventListener('swarm:metrics', handleMetrics as EventListener);
    window.addEventListener('agent:alert', handleAlert as EventListener);

    return () => {
      window.removeEventListener('swarm:metrics', handleMetrics as EventListener);
      window.removeEventListener('agent:alert', handleAlert as EventListener);
    };
  }, []);

  // Periodic status updates
  useEffect(() => {
    const interval = setInterval(updateStatuses, 2000);
    return () => clearInterval(interval);
  }, [updateStatuses]);

  const latestMetrics = metrics[metrics.length - 1];
  const uptime = swarmCoordinator.getUptime();

  return (
    <div className="min-h-screen bg-background">
      {/* Header */}
      <header className="border-b bg-card">
        <div className="container mx-auto px-4 py-4">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-3">
              <div className="relative">
                <Shield className="h-10 w-10 text-purple-600" />
                {isRunning && (
                  <span className="absolute -top-1 -right-1 flex h-3 w-3">
                    <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-green-400 opacity-75"></span>
                    <span className="relative inline-flex rounded-full h-3 w-3 bg-green-500"></span>
                  </span>
                )}
              </div>
              <div>
                <h1 className="text-2xl font-bold">Purple Hat AI</h1>
                <p className="text-sm text-muted-foreground">Cybersecurity Defense Swarm</p>
              </div>
            </div>
            
            <div className="flex items-center gap-3">
              <Badge variant={isRunning ? 'default' : 'secondary'} className="text-sm">
                {isRunning ? 'SWARM ACTIVE' : 'STANDBY'}
              </Badge>
              <Button
                variant={isRunning ? 'destructive' : 'default'}
                onClick={toggleSwarm}
                className="gap-2"
              >
                {isRunning ? <Square className="h-4 w-4" /> : <Play className="h-4 w-4" />}
                {isRunning ? 'Stop Swarm' : 'Start Swarm'}
              </Button>
              <Button variant="outline" onClick={exportData} className="gap-2">
                <Download className="h-4 w-4" />
                Export
              </Button>
            </div>
          </div>
        </div>
      </header>

      {/* Main Content */}
      <main className="container mx-auto px-4 py-6">
        <Tabs value={selectedTab} onValueChange={setSelectedTab}>
          <TabsList className="grid w-full grid-cols-5">
            <TabsTrigger value="overview">Overview</TabsTrigger>
            <TabsTrigger value="agents">Agents</TabsTrigger>
            <TabsTrigger value="threats">Threats</TabsTrigger>
            <TabsTrigger value="intel">Intel</TabsTrigger>
            <TabsTrigger value="logs">Logs</TabsTrigger>
          </TabsList>

          {/* Overview Tab */}
          <TabsContent value="overview" className="space-y-4">
            {/* Stats Cards */}
            <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
              <Card>
                <CardContent className="pt-6">
                  <div className="flex items-center justify-between">
                    <div>
                      <p className="text-sm text-muted-foreground">Uptime</p>
                      <p className="text-2xl font-mono font-bold">
                        {Math.floor(uptime / 3600000).toString().padStart(2, '0')}:
                        {Math.floor((uptime % 3600000) / 60000).toString().padStart(2, '0')}:
                        {Math.floor((uptime % 60000) / 1000).toString().padStart(2, '0')}
                      </p>
                    </div>
                    <Activity className="h-8 w-8 text-green-500" />
                  </div>
                </CardContent>
              </Card>

              <Card>
                <CardContent className="pt-6">
                  <div className="flex items-center justify-between">
                    <div>
                      <p className="text-sm text-muted-foreground">Events/sec</p>
                      <p className="text-2xl font-mono font-bold">
                        {latestMetrics?.eventsPerSecond?.toFixed(1) || '0.0'}
                      </p>
                    </div>
                    <Zap className="h-8 w-8 text-yellow-500" />
                  </div>
                </CardContent>
              </Card>

              <Card>
                <CardContent className="pt-6">
                  <div className="flex items-center justify-between">
                    <div>
                      <p className="text-sm text-muted-foreground">Blocked</p>
                      <p className="text-2xl font-mono font-bold">
                        {latestMetrics?.blockedAttacks?.toLocaleString() || '0'}
                      </p>
                    </div>
                    <Lock className="h-8 w-8 text-red-500" />
                  </div>
                </CardContent>
              </Card>

              <Card>
                <CardContent className="pt-6">
                  <div className="flex items-center justify-between">
                    <div>
                      <p className="text-sm text-muted-foreground">Honeypot Hits</p>
                      <p className="text-2xl font-mono font-bold">
                        {latestMetrics?.honeypotSessions?.toLocaleString() || '0'}
                      </p>
                    </div>
                    <Bug className="h-8 w-8 text-orange-500" />
                  </div>
                </CardContent>
              </Card>
            </div>

            {/* Active Alerts */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <AlertTriangle className="h-5 w-5" />
                  Active Alerts
                </CardTitle>
              </CardHeader>
              <CardContent>
                <ScrollArea className="h-64">
                  <div className="space-y-2">
                    {activeAlerts.length === 0 ? (
                      <p className="text-muted-foreground text-center py-8">No active alerts</p>
                    ) : (
                      activeAlerts.map((alert) => (
                        <div
                          key={alert.id}
                          className={`p-3 rounded-lg border ${
                            alert.severity === 'emergency' ? 'bg-red-100 border-red-300' :
                            alert.severity === 'critical' ? 'bg-orange-100 border-orange-300' :
                            alert.severity === 'warning' ? 'bg-yellow-100 border-yellow-300' :
                            'bg-muted'
                          }`}
                        >
                          <div className="flex items-center justify-between">
                            <span className="font-medium">{alert.message}</span>
                            <Badge variant={alert.severity === 'emergency' ? 'destructive' : 'secondary'}>
                              {alert.severity}
                            </Badge>
                          </div>
                          <p className="text-xs text-muted-foreground mt-1">
                            {new Date(alert.time).toLocaleString()}
                          </p>
                        </div>
                      ))
                    )}
                  </div>
                </ScrollArea>
              </CardContent>
            </Card>

            {/* Quick Actions */}
            <Card>
              <CardHeader>
                <CardTitle>Quick Actions</CardTitle>
              </CardHeader>
              <CardContent>
                <div className="flex flex-wrap gap-2">
                  <Button variant="outline" onClick={() => {
                    swarmCoordinator.issueCommand({
                      targetAgents: ['recon'],
                      action: 'scan_now',
                      parameters: {},
                      priority: 1
                    });
                  }}>
                    <Search className="h-4 w-4 mr-2" />
                    Trigger Recon
                  </Button>
                  <Button variant="outline" onClick={() => {
                    swarmCoordinator.issueCommand({
                      targetAgents: ['honeypot'],
                      action: 'deploy_lure',
                      parameters: { token: `lure-${Date.now()}` },
                      priority: 2
                    });
                  }}>
                    <Bug className="h-4 w-4 mr-2" />
                    Deploy Lure
                  </Button>
                  <Button variant="outline" onClick={updateStatuses}>
                    <RefreshCw className="h-4 w-4 mr-2" />
                    Refresh Status
                  </Button>
                </div>
              </CardContent>
            </Card>
          </TabsContent>

          {/* Agents Tab */}
          <TabsContent value="agents" className="space-y-4">
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
              {Object.entries(agentStatuses).map(([id, agent]) => (
                <AgentCard
                  key={id}
                  agent={agent}
                  onToggle={() => {
                    // Individual agent toggle would go here
                    console.log(`Toggle ${id}`);
                  }}
                />
              ))}
            </div>
          </TabsContent>

          {/* Threats Tab */}
          <TabsContent value="threats" className="space-y-4">
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Globe className="h-5 w-5" />
                  Threat Intelligence
                </CardTitle>
              </CardHeader>
              <CardContent>
                <div className="space-y-4">
                  <div className="grid grid-cols-3 gap-4">
                    <div className="bg-muted rounded-lg p-4 text-center">
                      <div className="text-3xl font-bold text-red-600">
                        {agentStatuses.state?.metrics?.bannedIPs || 0}
                      </div>
                      <div className="text-sm text-muted-foreground">Banned IPs</div>
                    </div>
                    <div className="bg-muted rounded-lg p-4 text-center">
                      <div className="text-3xl font-bold text-orange-600">
                        {agentStatuses.state?.metrics?.highRiskIPs || 0}
                      </div>
                      <div className="text-sm text-muted-foreground">High Risk</div>
                    </div>
                    <div className="bg-muted rounded-lg p-4 text-center">
                      <div className="text-3xl font-bold text-yellow-600">
                        {agentStatuses.state?.metrics?.autoEscalatePending || 0}
                      </div>
                      <div className="text-sm text-muted-foreground">Auto-Escalate</div>
                    </div>
                  </div>
                </div>
              </CardContent>
            </Card>

            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Lock className="h-5 w-5" />
                  WAF Rules
                </CardTitle>
              </CardHeader>
              <CardContent>
                <div className="space-y-2">
                  <div className="flex justify-between items-center">
                    <span>Active Rules</span>
                    <Badge>{agentStatuses.waf?.metrics?.activeRules || 0}</Badge>
                  </div>
                  <div className="flex justify-between items-center">
                    <span>Pending Recommendations</span>
                    <Badge variant="secondary">{agentStatuses.waf?.metrics?.pendingRecommendations || 0}</Badge>
                  </div>
                  <div className="flex justify-between items-center">
                    <span>Attack Patterns Detected</span>
                    <Badge variant="outline">{agentStatuses.waf?.metrics?.patternsDetected || 0}</Badge>
                  </div>
                </div>
              </CardContent>
            </Card>
          </TabsContent>

          {/* Intel Tab */}
          <TabsContent value="intel" className="space-y-4">
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Brain className="h-5 w-5" />
                  Threat Intel Sources
                </CardTitle>
              </CardHeader>
              <CardContent>
                <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
                  {['AbuseIPDB', 'GreyNoise', 'Pulsedive', 'AlienVault OTX', 'OpenPhish', 'VirusTotal'].map(source => (
                    <div key={source} className="flex items-center gap-2 p-3 bg-muted rounded-lg">
                      <div className="w-2 h-2 rounded-full bg-green-500" />
                      <span className="text-sm font-medium">{source}</span>
                    </div>
                  ))}
                </div>
              </CardContent>
            </Card>

            <Card>
              <CardHeader>
                <CardTitle>Blocklist Status</CardTitle>
              </CardHeader>
              <CardContent>
                <div className="space-y-2">
                  {Object.entries(agentStatuses.threatIntel?.metrics || {}).map(([key, value]) => (
                    <div key={key} className="flex justify-between items-center p-2 bg-muted rounded">
                      <span className="capitalize">{key.replace(/([A-Z])/g, ' $1').trim()}</span>
                      <Badge variant="secondary">{value as number}</Badge>
                    </div>
                  ))}
                </div>
              </CardContent>
            </Card>
          </TabsContent>

          {/* Logs Tab */}
          <TabsContent value="logs" className="space-y-4">
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Terminal className="h-5 w-5" />
                  System Logs
                </CardTitle>
              </CardHeader>
              <CardContent>
                <ScrollArea className="h-96">
                  <div className="space-y-1 font-mono text-sm">
                    {Object.values(agentStatuses).flatMap(a => a.logs || []).sort(
                      (a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime()
                    ).slice(0, 100).map((log, idx) => (
                      <div
                        key={idx}
                        className={`p-2 rounded ${
                          log.level === 'critical' ? 'bg-red-100 text-red-900' :
                          log.level === 'error' ? 'bg-red-50 text-red-800' :
                          log.level === 'warn' ? 'bg-yellow-50 text-yellow-800' :
                          'hover:bg-muted'
                        }`}
                      >
                        <span className="text-muted-foreground">
                          {new Date(log.timestamp).toLocaleTimeString()}
                        </span>
                        <span className={`ml-2 text-xs uppercase ${
                          log.level === 'critical' ? 'font-bold' : ''
                        }`}>
                          {log.level}
                        </span>
                        <span className="ml-2">{log.message}</span>
                      </div>
                    ))}
                  </div>
                </ScrollArea>
              </CardContent>
            </Card>
          </TabsContent>
        </Tabs>
      </main>

      {/* Footer */}
      <footer className="border-t bg-muted mt-8">
        <div className="container mx-auto px-4 py-4">
          <div className="flex items-center justify-between text-sm text-muted-foreground">
            <div className="flex items-center gap-4">
              <span>Purple Hat AI v1.0.0</span>
              <Separator orientation="vertical" className="h-4" />
              <span>8 Agents Active</span>
              <Separator orientation="vertical" className="h-4" />
              <span>24/7 Defense</span>
            </div>
            <div className="flex items-center gap-2">
              <Server className="h-4 w-4" />
              <span>SMB Protection Mode</span>
            </div>
          </div>
        </div>
      </footer>
    </div>
  );
}
