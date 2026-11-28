import React, { useEffect, useRef, useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { Eye, PlayCircle, Radio } from 'lucide-react';
import { getDemoStatus, replayDemo } from '../../api/demo';
import { useReadOnly } from '../../context/AuthContext';

/**
 * Slim banner shown on demo instances: says the session is read-only, shows
 * which attack is replaying (step by step) and offers "Replay attack now".
 * While a replay runs, every query is refreshed as each step lands so alerts
 * visibly arrive in whatever page the visitor is on.
 */
const DemoBanner: React.FC = () => {
  const readOnly = useReadOnly();
  const queryClient = useQueryClient();
  const [error, setError] = useState<string | null>(null);
  const [starting, setStarting] = useState(false);
  const lastStep = useRef<string | null>(null);

  const { data: status, refetch } = useQuery({
    queryKey: ['demo-status'],
    queryFn: getDemoStatus,
    refetchInterval: (q) => (q.state.data?.running ? 2000 : 15000),
  });

  useEffect(() => {
    const step = status?.running ? `${status.running}:${status.step_index}` : null;
    if (step !== lastStep.current) {
      if (lastStep.current !== null) {
        // a step landed (or the run finished): pull fresh alerts/events/cases
        queryClient.invalidateQueries({ predicate: (q) => q.queryKey[0] !== 'demo-status' });
      }
      lastStep.current = step;
    }
  }, [status?.running, status?.step_index, queryClient]);

  if (!status?.enabled) return null;

  const cooldown = status.replay_cooldown_seconds ?? 0;
  const running = status.running;
  const scenarioName = status.scenarios?.find((s) => s.id === running)?.name ?? running;

  const onReplay = async () => {
    setError(null);
    setStarting(true);
    try {
      await replayDemo();
      await refetch();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Replay failed');
    } finally {
      setStarting(false);
    }
  };

  return (
    <div className="sticky top-0 z-20 flex flex-wrap items-center gap-x-4 gap-y-1 px-4 lg:px-6 py-2 text-xs border-b border-cyber-accent/30 bg-cyber-accent/10 text-cyber-text">
      <span className="flex items-center gap-1.5 font-semibold text-cyber-accent">
        <Eye className="w-3.5 h-3.5" /> Live demo{readOnly ? ' · read-only' : ''}
      </span>
      {running ? (
        <span className="flex items-center gap-1.5 min-w-0">
          <Radio className="w-3.5 h-3.5 text-red-400 animate-pulse flex-shrink-0" />
          <span className="truncate">
            Replaying <strong>{scenarioName}</strong> — step {status.step_index}/{status.step_total}: {status.current_step}
          </span>
        </span>
      ) : (
        <span className="text-cyber-muted">
          Scripted attacks replay every {status.replay_interval_minutes} min through the real detection pipeline;
          data older than {status.retention_hours} h is pruned.
        </span>
      )}
      <span className="ml-auto flex items-center gap-2">
        {error && <span className="text-red-400">{error}</span>}
        <button
          onClick={onReplay}
          disabled={!!running || starting || cooldown > 0}
          className="cyber-btn-primary text-xs flex items-center gap-1.5 py-1 disabled:opacity-50"
          title="Replays the next attack scenario for everyone viewing the demo"
        >
          <PlayCircle className="w-3.5 h-3.5" />
          {running ? 'Replaying…' : cooldown > 0 ? `Replay in ${cooldown}s` : 'Replay attack now'}
        </button>
      </span>
    </div>
  );
};

export default DemoBanner;
