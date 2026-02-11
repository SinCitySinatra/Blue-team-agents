import { useState } from 'react';
import { Card, CardHeader, CardTitle, CardContent } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { ScrollArea } from '@/components/ui/scroll-area';
import { Activity, AlertCircle, CheckCircle, Pause, Play, Terminal } from 'lucide-react';
import type { AgentStatus } from '@/types/agents';

interface AgentCardProps {
  agent: AgentStatus;
  onToggle?: () => void;
}

const statusColors = {
  active: 'bg-green-500',
  idle: 'bg-yellow-500',
  error: 'bg-red-500',
  warning: 'bg-orange-500'
};



export function AgentCard({ agent, onToggle }: AgentCardProps) {
  const [showLogs, setShowLogs] = useState(false);

  return (
    <Card className="w-full">
      <CardHeader className="pb-2">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2">
            <div className={`w-3 h-3 rounded-full ${statusColors[agent.status]}`} />
            <CardTitle className="text-lg font-semibold">{agent.name}</CardTitle>
          </div>
          <div className="flex items-center gap-2">
            <Badge variant={agent.status === 'active' ? 'default' : 'secondary'}>
              {agent.status.toUpperCase()}
            </Badge>
            <Button
              variant="ghost"
              size="icon"
              onClick={onToggle}
              className="h-8 w-8"
            >
              {agent.status === 'active' ? <Pause className="h-4 w-4" /> : <Play className="h-4 w-4" />}
            </Button>
          </div>
        </div>
      </CardHeader>
      <CardContent>
        <div className="space-y-4">
          {/* Metrics */}
          <div className="grid grid-cols-2 gap-2">
            {Object.entries(agent.metrics).map(([key, value]) => (
              <div key={key} className="bg-muted rounded-lg p-2">
                <div className="text-xs text-muted-foreground capitalize">
                  {key.replace(/([A-Z])/g, ' $1').trim()}
                </div>
                <div className="text-lg font-mono font-semibold">
                  {typeof value === 'number' ? value.toLocaleString() : value}
                </div>
              </div>
            ))}
          </div>

          {/* Timing Info */}
          <div className="flex items-center justify-between text-xs text-muted-foreground">
            <div className="flex items-center gap-1">
              <Activity className="h-3 w-3" />
              Last: {new Date(agent.lastRun).toLocaleTimeString()}
            </div>
            <div>Next: {new Date(agent.nextRun).toLocaleTimeString()}</div>
          </div>

          {/* Logs Toggle */}
          <Button
            variant="outline"
            size="sm"
            className="w-full"
            onClick={() => setShowLogs(!showLogs)}
          >
            <Terminal className="h-4 w-4 mr-2" />
            {showLogs ? 'Hide Logs' : 'Show Logs'}
          </Button>

          {/* Logs */}
          {showLogs && (
            <ScrollArea className="h-48 rounded-md border">
              <div className="p-2 space-y-1">
                {agent.logs.map((log, idx) => (
                  <div
                    key={idx}
                    className={`text-xs font-mono p-1 rounded ${
                      log.level === 'error' ? 'bg-red-100 text-red-800' :
                      log.level === 'warn' ? 'bg-yellow-100 text-yellow-800' :
                      log.level === 'critical' ? 'bg-red-200 text-red-900 font-bold' :
                      'bg-muted'
                    }`}
                  >
                    <span className="text-muted-foreground">
                      {new Date(log.timestamp).toLocaleTimeString()}
                    </span>
                    <span className="ml-2 uppercase text-[10px]">{log.level}</span>
                    <span className="ml-2">{log.message}</span>
                  </div>
                ))}
              </div>
            </ScrollArea>
          )}
        </div>
      </CardContent>
    </Card>
  );
}
