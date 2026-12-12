import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  AlertCircle,
  Ban,
  CheckCircle2,
  RefreshCw,
  Search,
  XCircle,
} from 'lucide-react';
import { useAuth } from '../../context/AuthContext';
import { ApiError, securityApi } from '../../services/api';
import type { AuditLogEntry } from '../../types/auth';

type StatusBucket = 'all' | 'SUCCESS' | 'FAILED' | 'BLOCKED';

function mapOutcomeToStatus(outcome: AuditLogEntry['outcome']): 'SUCCESS' | 'FAILED' | 'BLOCKED' {
  if (outcome === 'blocked') return 'BLOCKED';
  if (outcome === 'failure' || outcome === 'warning') return 'FAILED';
  return 'SUCCESS';
}

export function AuditLogsView() {
  const { token } = useAuth();
  const [logs, setLogs] = useState<AuditLogEntry[]>([]);
  const [loading, setLoading] = useState(true);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [searchQuery, setSearchQuery] = useState('');
  const [statusFilter, setStatusFilter] = useState<StatusBucket>('all');

  const loadLogs = useCallback(async () => {
    if (!token) return;
    setLoading(true);
    setErrorMsg(null);
    try {
      const res = await securityApi.getAuditLogs(token);
      setLogs(res.logs);
    } catch (err) {
      setErrorMsg(err instanceof ApiError ? err.message : 'Unable to load security audit trail.');
    } finally {
      setLoading(false);
    }
  }, [token]);

  useEffect(() => {
    void loadLogs();
  }, [loadLogs]);

  const filteredLogs = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return logs.filter((entry) => {
      const status = mapOutcomeToStatus(entry.outcome);
      if (statusFilter !== 'all' && status !== statusFilter) {
        return false;
      }
      if (!q) return true;
      return (
        entry.eventType.toLowerCase().includes(q) ||
        entry.email.toLowerCase().includes(q) ||
        entry.details.toLowerCase().includes(q) ||
        entry.ipAddress.toLowerCase().includes(q)
      );
    });
  }, [logs, statusFilter, searchQuery]);

  const formatTimestamp = (ms: number) =>
    new Date(ms).toLocaleString(undefined, {
      month: 'short',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
    });

  const renderStatusPill = (outcome: AuditLogEntry['outcome']) => {
    const status = mapOutcomeToStatus(outcome);
    if (status === 'SUCCESS') {
      return (
        <span className="inline-flex items-center gap-1 rounded-full bg-emerald-100 px-2.5 py-0.5 text-[11px] font-semibold text-emerald-800 dark:bg-emerald-500/15 dark:text-emerald-300">
          <CheckCircle2 className="h-3 w-3 shrink-0" />
          <span>SUCCESS</span>
        </span>
      );
    }
    if (status === 'BLOCKED') {
      return (
        <span className="inline-flex items-center gap-1 rounded-full bg-amber-100 px-2.5 py-0.5 text-[11px] font-semibold text-amber-900 dark:bg-pink-500/20 dark:text-pink-300">
          <Ban className="h-3 w-3 shrink-0" />
          <span>BLOCKED</span>
        </span>
      );
    }
    return (
      <span className="inline-flex items-center gap-1 rounded-full bg-rose-100 px-2.5 py-0.5 text-[11px] font-semibold text-rose-800 dark:bg-rose-500/20 dark:text-rose-300">
        <XCircle className="h-3 w-3 shrink-0" />
        <span>FAILED</span>
      </span>
    );
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-lg font-semibold text-slate-900 dark:text-white">
            Live Security Audit Trail
          </h2>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-300">
            Searchable chronological log of registrations, logins, lockouts, MFA events, and session
            revocations.
          </p>
        </div>

        <button
          type="button"
          onClick={() => void loadLogs()}
          className="inline-flex min-h-[44px] items-center gap-1.5 rounded-xl border border-slate-300 bg-white px-4 text-xs font-semibold text-slate-800 hover:bg-slate-100 dark:border-white/15 dark:bg-[#121520] dark:text-slate-200 whitespace-nowrap"
        >
          <RefreshCw className="h-3.5 w-3.5" />
          <span>Refresh</span>
        </button>
      </div>

      {/* Filter & Search Toolbar */}
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div className="relative w-full sm:max-w-xs">
          <Search className="pointer-events-none absolute top-1/2 left-3.5 h-4 w-4 -translate-y-1/2 text-slate-400" />
          <input
            type="search"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Filter by event, email, or IP..."
            className="h-11 w-full rounded-xl border border-slate-300 bg-white pr-3 pl-10 text-sm text-slate-900 placeholder:text-slate-400 focus:border-amber-500 focus:outline-none dark:border-white/15 dark:bg-[#121520] dark:text-white dark:placeholder:text-slate-500 dark:focus:border-sky-400"
          />
        </div>

        <div className="grid grid-cols-4 gap-1 rounded-xl border border-slate-200 bg-[#F8FAFC] p-1 dark:border-white/10 dark:bg-[#121520]">
          {(['all', 'SUCCESS', 'FAILED', 'BLOCKED'] as const).map((tab) => (
            <button
              key={tab}
              type="button"
              onClick={() => setStatusFilter(tab)}
              className={`min-h-[38px] rounded-lg px-2.5 text-xs font-semibold transition-colors whitespace-nowrap ${
                statusFilter === tab
                  ? 'bg-slate-900 text-amber-400 dark:bg-blue-600 dark:text-white'
                  : 'text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-white'
              }`}
            >
              {tab === 'all' ? 'All' : tab}
            </button>
          ))}
        </div>
      </div>

      {errorMsg && (
        <div
          role="alert"
          className="flex items-start gap-3 rounded-xl border border-rose-300 bg-rose-50 px-4 py-3 text-sm text-rose-900 dark:border-rose-500/40 dark:bg-rose-500/10 dark:text-rose-200"
        >
          <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-600 dark:text-rose-400" />
          <span>{errorMsg}</span>
        </div>
      )}

      {/* Mobile Audit Card List */}
      <div className="space-y-3 md:hidden">
        {loading ? (
          Array.from({ length: 4 }).map((_, idx) => (
            <div
              key={idx}
              className="h-24 animate-pulse rounded-2xl border border-slate-200 bg-[#F8FAFC] dark:border-white/10 dark:bg-[#121520]"
            />
          ))
        ) : filteredLogs.length === 0 ? (
          <div className="rounded-2xl border border-slate-200 bg-[#F8FAFC] p-6 text-center text-sm text-slate-500 dark:border-white/10 dark:bg-[#121520] dark:text-slate-400">
            No audit entries match the current filter.
          </div>
        ) : (
          filteredLogs.map((entry) => (
            <div
              key={entry.id}
              className="rounded-2xl border border-slate-200 bg-[#F8FAFC] p-4 dark:border-white/10 dark:bg-[#121520]"
            >
              <div className="flex items-center justify-between gap-2">
                <span className="font-mono text-xs font-semibold text-slate-900 dark:text-sky-300">
                  {entry.eventType}
                </span>
                {renderStatusPill(entry.outcome)}
              </div>
              <p className="mt-2 text-xs text-slate-700 dark:text-slate-200">{entry.details}</p>
              <div className="mt-2 flex flex-wrap items-center gap-x-2 gap-y-1 font-mono text-[11px] text-slate-500 dark:text-slate-400 tabular-nums">
                <span>{entry.email}</span>
                <span aria-hidden="true">·</span>
                <span>{entry.ipAddress}</span>
                <span aria-hidden="true">·</span>
                <span>{formatTimestamp(entry.timestamp)}</span>
              </div>
            </div>
          ))
        )}
      </div>

      {/* Desktop Audit Table */}
      <div className="hidden overflow-hidden rounded-2xl border border-slate-200 bg-[#F8FAFC] md:block dark:border-white/10 dark:bg-[#121520]">
        <div className="overflow-x-auto">
          <table className="w-full border-collapse text-left text-sm">
            <thead>
              <tr className="border-b border-slate-200 bg-white text-xs font-semibold text-slate-600 dark:border-white/10 dark:bg-[#090A0F] dark:text-slate-400">
                <th className="px-4 py-3.5">Timestamp</th>
                <th className="px-4 py-3.5">Event</th>
                <th className="px-4 py-3.5">Status</th>
                <th className="px-4 py-3.5">Account</th>
                <th className="px-4 py-3.5">IP Address</th>
                <th className="px-4 py-3.5">Details</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-white/10">
              {loading ? (
                Array.from({ length: 4 }).map((_, idx) => (
                  <tr key={idx} className="h-12">
                    <td colSpan={6} className="px-4 py-3">
                      <div className="h-4 w-full animate-pulse rounded bg-slate-200 dark:bg-white/10" />
                    </td>
                  </tr>
                ))
              ) : filteredLogs.length === 0 ? (
                <tr>
                  <td
                    colSpan={6}
                    className="px-4 py-10 text-center text-sm text-slate-500 dark:text-slate-400"
                  >
                    No audit entries match the current filter.
                  </td>
                </tr>
              ) : (
                filteredLogs.map((entry) => (
                  <tr key={entry.id} className="hover:bg-white/70 dark:hover:bg-white/5">
                    <td className="whitespace-nowrap px-4 py-3 font-mono text-xs text-slate-600 dark:text-slate-400 tabular-nums">
                      {formatTimestamp(entry.timestamp)}
                    </td>
                    <td className="whitespace-nowrap px-4 py-3 font-mono text-xs font-semibold text-slate-900 dark:text-sky-300">
                      {entry.eventType}
                    </td>
                    <td className="whitespace-nowrap px-4 py-3">
                      {renderStatusPill(entry.outcome)}
                    </td>
                    <td className="px-4 py-3 text-xs text-slate-700 dark:text-slate-200">
                      {entry.email}
                    </td>
                    <td className="whitespace-nowrap px-4 py-3 font-mono text-xs text-slate-600 dark:text-slate-400 tabular-nums">
                      {entry.ipAddress}
                    </td>
                    <td className="px-4 py-3 text-xs text-slate-700 dark:text-slate-300">
                      {entry.details}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
