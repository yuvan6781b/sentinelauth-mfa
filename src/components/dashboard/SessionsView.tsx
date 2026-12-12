import { useCallback, useEffect, useState } from 'react';
import {
  AlertCircle,
  CheckCircle2,
  Laptop,
  LogOut,
  Plus,
  RefreshCw,
  Smartphone,
  XCircle,
} from 'lucide-react';
import { useAuth } from '../../context/AuthContext';
import { ApiError, securityApi } from '../../services/api';
import type { SessionInfo } from '../../types/auth';

const METHOD_DISPLAY: Record<SessionInfo['verifiedMethod'], string> = {
  totp: 'TOTP Authenticator',
  email_otp: 'Email OTP',
  backup_code: 'Backup Code',
  password_only: 'Password Only',
};

export function SessionsView() {
  const { token } = useAuth();
  const [sessions, setSessions] = useState<SessionInfo[]>([]);
  const [loading, setLoading] = useState(true);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const loadSessions = useCallback(async () => {
    if (!token) return;
    setLoading(true);
    setErrorMsg(null);
    try {
      const res = await securityApi.getSessions(token);
      setSessions(res.sessions);
    } catch (err) {
      setErrorMsg(err instanceof ApiError ? err.message : 'Unable to load active sessions.');
    } finally {
      setLoading(false);
    }
  }, [token]);

  useEffect(() => {
    void loadSessions();
  }, [loadSessions]);

  const handleSimulateDevice = async () => {
    if (!token) return;
    setBusyId('simulate');
    setErrorMsg(null);
    try {
      await securityApi.simulateSession(token);
      await loadSessions();
    } catch (err) {
      setErrorMsg(err instanceof ApiError ? err.message : 'Unable to simulate device login.');
    } finally {
      setBusyId(null);
    }
  };

  const handleRevoke = async (sessionId: string) => {
    if (!token) return;
    setBusyId(sessionId);
    setErrorMsg(null);
    try {
      await securityApi.revokeSession(token, sessionId);
      await loadSessions();
    } catch (err) {
      setErrorMsg(err instanceof ApiError ? err.message : 'Unable to revoke session.');
    } finally {
      setBusyId(null);
    }
  };

  const handleRevokeOthers = async () => {
    if (!token) return;
    setBusyId('revoke-others');
    setErrorMsg(null);
    try {
      await securityApi.revokeOtherSessions(token);
      await loadSessions();
    } catch (err) {
      setErrorMsg(err instanceof ApiError ? err.message : 'Unable to revoke other sessions.');
    } finally {
      setBusyId(null);
    }
  };

  const formatTimestamp = (ms: number) =>
    new Date(ms).toLocaleString(undefined, {
      month: 'short',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
    });

  const activeOtherCount = sessions.filter(
    (s) => !s.isCurrent && s.revokedAt === null && s.expiresAt > Date.now()
  ).length;

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h2 className="text-lg font-semibold text-slate-900 dark:text-white">
            Active &amp; Multi-Device Sessions
          </h2>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-300">
            Inspect authenticated iOS, Android, and desktop logins and revoke sessions instantly.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            disabled={busyId === 'simulate'}
            onClick={() => void handleSimulateDevice()}
            className="inline-flex min-h-[44px] items-center gap-1.5 rounded-xl border border-slate-300 bg-white px-3.5 text-xs font-semibold text-slate-800 hover:bg-slate-100 dark:border-white/15 dark:bg-[#121520] dark:text-sky-300 dark:hover:bg-white/10 whitespace-nowrap"
          >
            <Plus className="h-3.5 w-3.5" />
            <span>{busyId === 'simulate' ? 'Adding...' : 'Simulate Device'}</span>
          </button>

          <button
            type="button"
            onClick={() => void loadSessions()}
            className="inline-flex min-h-[44px] items-center gap-1.5 rounded-xl border border-slate-300 bg-white px-3.5 text-xs font-semibold text-slate-800 hover:bg-slate-100 dark:border-white/15 dark:bg-[#121520] dark:text-slate-200 whitespace-nowrap"
          >
            <RefreshCw className="h-3.5 w-3.5" />
            <span>Refresh</span>
          </button>

          <button
            type="button"
            disabled={activeOtherCount === 0 || busyId === 'revoke-others'}
            onClick={() => void handleRevokeOthers()}
            className="inline-flex min-h-[44px] items-center gap-1.5 rounded-xl bg-slate-900 px-3.5 text-xs font-semibold text-amber-400 hover:bg-slate-800 disabled:bg-slate-200 disabled:text-slate-500 dark:bg-pink-600 dark:text-white dark:hover:bg-pink-500 dark:disabled:bg-white/10 whitespace-nowrap"
          >
            <LogOut className="h-3.5 w-3.5" />
            <span>Revoke Others ({activeOtherCount})</span>
          </button>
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

      {/* Mobile Touch Card List */}
      <div className="space-y-3 md:hidden">
        {loading ? (
          Array.from({ length: 3 }).map((_, idx) => (
            <div
              key={idx}
              className="h-28 animate-pulse rounded-2xl border border-slate-200 bg-[#F8FAFC] dark:border-white/10 dark:bg-[#121520]"
            />
          ))
        ) : sessions.length === 0 ? (
          <div className="rounded-2xl border border-slate-200 bg-[#F8FAFC] p-6 text-center text-sm text-slate-500 dark:border-white/10 dark:bg-[#121520] dark:text-slate-400">
            No recorded sessions found.
          </div>
        ) : (
          sessions.map((s) => {
            const isRevoked = s.revokedAt !== null;
            const isExpired = !isRevoked && s.expiresAt <= Date.now();
            const isActive = !isRevoked && !isExpired;
            const isMobileDevice =
              s.deviceLabel.includes('iPhone') || s.deviceLabel.includes('Android');

            return (
              <div
                key={s.id}
                className="rounded-2xl border border-slate-200 bg-[#F8FAFC] p-4 dark:border-white/10 dark:bg-[#121520]"
              >
                <div className="flex items-start justify-between gap-3">
                  <div className="flex items-center gap-2.5 min-w-0">
                    {isMobileDevice ? (
                      <Smartphone className="h-4 w-4 shrink-0 text-amber-600 dark:text-sky-400" />
                    ) : (
                      <Laptop className="h-4 w-4 shrink-0 text-slate-600 dark:text-slate-400" />
                    )}
                    <span className="truncate text-sm font-semibold text-slate-900 dark:text-white">
                      {s.deviceLabel}
                    </span>
                  </div>

                  {s.isCurrent ? (
                    <span className="rounded-md bg-emerald-100 px-2 py-0.5 text-[11px] font-semibold text-emerald-800 dark:bg-emerald-500/20 dark:text-emerald-300 shrink-0">
                      Current Device
                    </span>
                  ) : isRevoked ? (
                    <span className="rounded-md bg-rose-100 px-2 py-0.5 text-[11px] font-semibold text-rose-800 dark:bg-rose-500/20 dark:text-rose-300 shrink-0">
                      Revoked
                    </span>
                  ) : isExpired ? (
                    <span className="text-xs text-slate-500 shrink-0">Expired</span>
                  ) : (
                    <span className="rounded-md bg-blue-100 px-2 py-0.5 text-[11px] font-semibold text-blue-800 dark:bg-blue-500/20 dark:text-sky-300 shrink-0">
                      Active
                    </span>
                  )}
                </div>

                <div className="mt-2.5 flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-xs text-slate-600 dark:text-slate-400 tabular-nums">
                  <span>{s.ipAddress}</span>
                  <span aria-hidden="true">·</span>
                  <span>{METHOD_DISPLAY[s.verifiedMethod]}</span>
                  <span aria-hidden="true">·</span>
                  <span>{formatTimestamp(s.lastActiveAt)}</span>
                </div>

                {isActive && !s.isCurrent && (
                  <button
                    type="button"
                    disabled={busyId === s.id}
                    onClick={() => void handleRevoke(s.id)}
                    className="mt-3 min-h-[44px] w-full rounded-xl border border-rose-300 bg-white text-xs font-semibold text-rose-700 hover:bg-rose-50 dark:border-rose-500/40 dark:bg-[#090A0F] dark:text-rose-300"
                  >
                    {busyId === s.id ? 'Revoking...' : 'Revoke Session'}
                  </button>
                )}
              </div>
            );
          })
        )}
      </div>

      {/* Desktop Table */}
      <div className="hidden overflow-hidden rounded-2xl border border-slate-200 bg-[#F8FAFC] md:block dark:border-white/10 dark:bg-[#121520]">
        <div className="overflow-x-auto">
          <table className="w-full border-collapse text-left text-sm">
            <thead>
              <tr className="border-b border-slate-200 bg-white text-xs font-semibold text-slate-600 dark:border-white/10 dark:bg-[#090A0F] dark:text-slate-400">
                <th className="px-4 py-3.5">Device &amp; Client</th>
                <th className="px-4 py-3.5">Auth Factor</th>
                <th className="px-4 py-3.5">IP Address</th>
                <th className="px-4 py-3.5">Last Active</th>
                <th className="px-4 py-3.5">State</th>
                <th className="px-4 py-3.5 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-white/10">
              {loading ? (
                Array.from({ length: 3 }).map((_, idx) => (
                  <tr key={idx} className="h-12">
                    <td colSpan={6} className="px-4 py-3">
                      <div className="h-4 w-full animate-pulse rounded bg-slate-200 dark:bg-white/10" />
                    </td>
                  </tr>
                ))
              ) : sessions.length === 0 ? (
                <tr>
                  <td
                    colSpan={6}
                    className="px-4 py-10 text-center text-sm text-slate-500 dark:text-slate-400"
                  >
                    No recorded sessions found for this account.
                  </td>
                </tr>
              ) : (
                sessions.map((s) => {
                  const isRevoked = s.revokedAt !== null;
                  const isExpired = !isRevoked && s.expiresAt <= Date.now();
                  const isActive = !isRevoked && !isExpired;
                  const isMobileDevice =
                    s.deviceLabel.includes('iPhone') || s.deviceLabel.includes('Android');

                  return (
                    <tr key={s.id} className="hover:bg-white/70 dark:hover:bg-white/5">
                      <td className="px-4 py-3 font-medium text-slate-900 dark:text-white">
                        <div className="flex items-center gap-2.5">
                          {isMobileDevice ? (
                            <Smartphone className="h-4 w-4 shrink-0 text-amber-600 dark:text-sky-400" />
                          ) : (
                            <Laptop className="h-4 w-4 shrink-0 text-slate-500 dark:text-slate-400" />
                          )}
                          <span>{s.deviceLabel}</span>
                        </div>
                      </td>
                      <td className="px-4 py-3 text-slate-600 dark:text-slate-300">
                        {METHOD_DISPLAY[s.verifiedMethod]}
                      </td>
                      <td className="px-4 py-3 font-mono text-xs text-slate-600 dark:text-slate-300 tabular-nums">
                        {s.ipAddress}
                      </td>
                      <td className="px-4 py-3 font-mono text-xs text-slate-600 dark:text-slate-300 tabular-nums">
                        {formatTimestamp(s.lastActiveAt)}
                      </td>
                      <td className="px-4 py-3">
                        {isRevoked ? (
                          <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-rose-700 dark:text-rose-400">
                            <XCircle className="h-3.5 w-3.5" />
                            <span>Revoked</span>
                          </span>
                        ) : isExpired ? (
                          <span className="text-xs text-slate-500">Expired</span>
                        ) : s.isCurrent ? (
                          <span className="inline-flex items-center gap-1.5 rounded-md bg-emerald-100 px-2 py-0.5 text-xs font-semibold text-emerald-800 dark:bg-emerald-500/20 dark:text-emerald-300">
                            <CheckCircle2 className="h-3.5 w-3.5" />
                            <span>Current Device</span>
                          </span>
                        ) : (
                          <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-amber-700 dark:text-sky-400">
                            <CheckCircle2 className="h-3.5 w-3.5" />
                            <span>Active</span>
                          </span>
                        )}
                      </td>
                      <td className="px-4 py-3 text-right">
                        {isActive && !s.isCurrent ? (
                          <button
                            type="button"
                            disabled={busyId === s.id}
                            onClick={() => void handleRevoke(s.id)}
                            className="min-h-[36px] rounded-lg border border-slate-300 bg-white px-3 text-xs font-semibold text-slate-800 hover:border-rose-300 hover:bg-rose-50 hover:text-rose-700 dark:border-white/15 dark:bg-[#090A0F] dark:text-slate-200 dark:hover:border-rose-500/50 dark:hover:text-rose-300 whitespace-nowrap"
                          >
                            {busyId === s.id ? 'Revoking...' : 'Revoke Session'}
                          </button>
                        ) : (
                          <span className="text-xs text-slate-400">—</span>
                        )}
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
