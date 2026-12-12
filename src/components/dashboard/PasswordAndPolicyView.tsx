import { useCallback, useEffect, useState, type FormEvent } from 'react';
import {
  AlertCircle,
  Check,
  KeyRound,
  LockOpen,
  Shield,
  SlidersHorizontal,
} from 'lucide-react';
import { useAuth } from '../../context/AuthContext';
import { ApiError, securityApi } from '../../services/api';
import type {
  AdminUserSummary,
  RuntimeSecuritySettings,
  SecurityPolicySpec,
} from '../../types/auth';
import { checkPasswordPolicy } from '../../utils/passwordPolicy';

export function PasswordAndPolicyView() {
  const { token, user } = useAuth();
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [revokeOthers, setRevokeOthers] = useState(true);

  const [policySpec, setPolicySpec] = useState<SecurityPolicySpec | null>(null);
  const [settings, setSettings] = useState<RuntimeSecuritySettings>({
    maxFailedAttempts: 5,
    lockoutDurationMinutes: 5,
  });
  const [adminUsers, setAdminUsers] = useState<AdminUserSummary[]>([]);
  const [unlockingId, setUnlockingId] = useState<string | null>(null);

  const [submittingPwd, setSubmittingPwd] = useState(false);
  const [savingPolicy, setSavingPolicy] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [successMsg, setSuccessMsg] = useState<string | null>(null);

  const checklist = checkPasswordPolicy(newPassword);
  const isAdmin = user?.role === 'admin';

  const loadData = useCallback(async () => {
    if (!token) return;
    try {
      const res = await securityApi.getPolicy(token);
      setPolicySpec(res.policy);
      setSettings(res.settings);

      if (isAdmin) {
        const usersRes = await securityApi.getAdminUsers(token);
        setAdminUsers(usersRes.users);
      }
    } catch {
      // Handled silently on initial fetch
    }
  }, [isAdmin, token]);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  const handlePasswordSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!token) return;

    setErrorMsg(null);
    setSuccessMsg(null);

    if (!checklist.isAcceptable) {
      setErrorMsg('New password must satisfy all 5 policy checks.');
      return;
    }
    if (newPassword !== confirmPassword) {
      setErrorMsg('New passwords do not match.');
      return;
    }

    setSubmittingPwd(true);
    try {
      await securityApi.changePassword(token, {
        currentPassword,
        newPassword,
        revokeOthers,
      });
      setCurrentPassword('');
      setNewPassword('');
      setConfirmPassword('');
      setSuccessMsg(
        revokeOthers
          ? 'Password re-hashed and all other sessions were revoked.'
          : 'Password updated successfully.'
      );
    } catch (err) {
      setErrorMsg(err instanceof ApiError ? err.message : 'Unable to update password.');
    } finally {
      setSubmittingPwd(false);
    }
  };

  const handleSaveSettings = async (e: FormEvent) => {
    e.preventDefault();
    if (!token || !isAdmin) return;

    setErrorMsg(null);
    setSuccessMsg(null);
    setSavingPolicy(true);

    try {
      const res = await securityApi.updateSettings(token, settings);
      setSettings(res.settings);
      await loadData();
      setSuccessMsg('Updated brute-force lockout policy thresholds.');
    } catch (err) {
      setErrorMsg(err instanceof ApiError ? err.message : 'Unable to update lockout policy.');
    } finally {
      setSavingPolicy(false);
    }
  };

  const handleUnlockUser = async (userId: string) => {
    if (!token || !isAdmin) return;
    setErrorMsg(null);
    setSuccessMsg(null);
    setUnlockingId(userId);
    try {
      await securityApi.unlockUser(token, userId);
      await loadData();
      setSuccessMsg('Account unlocked and failed login counter reset.');
    } catch (err) {
      setErrorMsg(err instanceof ApiError ? err.message : 'Unable to unlock user account.');
    } finally {
      setUnlockingId(null);
    }
  };

  return (
    <div className="space-y-6">
      {errorMsg && (
        <div
          role="alert"
          className="flex items-start gap-3 rounded-xl border border-rose-300 bg-rose-50 px-4 py-3 text-sm text-rose-900 dark:border-rose-500/40 dark:bg-rose-500/10 dark:text-rose-200"
        >
          <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-600 dark:text-rose-400" />
          <span>{errorMsg}</span>
        </div>
      )}

      {successMsg && (
        <div
          role="status"
          className="flex items-start gap-3 rounded-xl border border-emerald-300 bg-emerald-50 px-4 py-3 text-sm text-emerald-900 dark:border-emerald-500/40 dark:bg-emerald-500/10 dark:text-emerald-200"
        >
          <Check className="mt-0.5 h-4 w-4 shrink-0 text-emerald-600 dark:text-emerald-400" />
          <span>{successMsg}</span>
        </div>
      )}

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        {/* Password Rotation */}
        <section className="rounded-2xl border border-slate-200 bg-[#F8FAFC] p-5 sm:p-6 lg:col-span-6 dark:border-white/10 dark:bg-[#121520]">
          <div className="flex items-center gap-2.5">
            <KeyRound className="h-5 w-5 text-amber-600 dark:text-sky-400" />
            <h2 className="text-base font-semibold text-slate-900 dark:text-white">
              Rotate Account Password
            </h2>
          </div>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-300">
            Generates a fresh 16-byte salt and derives a new scrypt key hash on the server.
          </p>

          <form onSubmit={handlePasswordSubmit} className="mt-5 space-y-4">
            <div>
              <label className="mb-1.5 block text-xs font-medium text-slate-700 dark:text-slate-300">
                Current password
              </label>
              <input
                type="password"
                required
                value={currentPassword}
                onChange={(e) => setCurrentPassword(e.target.value)}
                className="h-12 w-full rounded-xl border border-slate-300 bg-white px-3.5 text-sm text-slate-900 focus:border-amber-500 focus:outline-none dark:border-white/15 dark:bg-[#090A0F] dark:text-white dark:focus:border-sky-400"
              />
            </div>

            <div>
              <label className="mb-1.5 block text-xs font-medium text-slate-700 dark:text-slate-300">
                New password
              </label>
              <input
                type="password"
                required
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
                className="h-12 w-full rounded-xl border border-slate-300 bg-white px-3.5 text-sm text-slate-900 focus:border-amber-500 focus:outline-none dark:border-white/15 dark:bg-[#090A0F] dark:text-white dark:focus:border-sky-400"
              />
            </div>

            <div className="grid grid-cols-2 gap-1.5 rounded-xl border border-slate-200 bg-white p-3 text-xs dark:border-white/10 dark:bg-[#090A0F]">
              {[
                { ok: checklist.minLength, label: '8+ characters' },
                { ok: checklist.hasUppercase, label: 'Uppercase letter' },
                { ok: checklist.hasLowercase, label: 'Lowercase letter' },
                { ok: checklist.hasNumber, label: 'Numeric digit' },
                { ok: checklist.hasSymbol, label: 'Special symbol' },
              ].map((item) => (
                <div
                  key={item.label}
                  className={`flex items-center gap-1.5 ${
                    item.ok
                      ? 'text-emerald-700 dark:text-emerald-400'
                      : 'text-slate-500 dark:text-slate-400'
                  }`}
                >
                  <Check
                    className={`h-3.5 w-3.5 ${
                      item.ok
                        ? 'text-emerald-600 dark:text-emerald-400'
                        : 'text-slate-300 dark:text-slate-600'
                    }`}
                  />
                  <span>{item.label}</span>
                </div>
              ))}
            </div>

            <div>
              <label className="mb-1.5 block text-xs font-medium text-slate-700 dark:text-slate-300">
                Confirm new password
              </label>
              <input
                type="password"
                required
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                className="h-12 w-full rounded-xl border border-slate-300 bg-white px-3.5 text-sm text-slate-900 focus:border-amber-500 focus:outline-none dark:border-white/15 dark:bg-[#090A0F] dark:text-white dark:focus:border-sky-400"
              />
            </div>

            <label className="flex min-h-[40px] items-center gap-2.5 text-xs text-slate-700 dark:text-slate-300">
              <input
                type="checkbox"
                checked={revokeOthers}
                onChange={(e) => setRevokeOthers(e.target.checked)}
                className="h-4 w-4 rounded border-slate-300 accent-amber-600 dark:accent-blue-600"
              />
              <span>Revoke all other active sessions upon password change</span>
            </label>

            <button
              type="submit"
              disabled={submittingPwd}
              className="min-h-[48px] w-full rounded-xl bg-slate-900 px-5 text-xs font-semibold text-amber-400 hover:bg-slate-800 disabled:bg-slate-300 dark:bg-blue-600 dark:text-white dark:hover:bg-blue-500"
            >
              {submittingPwd ? 'Updating password...' : 'Update & Re-Hash Password'}
            </button>
          </form>
        </section>

        {/* Lockout Threshold & Crypto Spec */}
        <section className="space-y-6 lg:col-span-6">
          <div className="rounded-2xl border border-slate-200 bg-[#F8FAFC] p-5 sm:p-6 dark:border-white/10 dark:bg-[#121520]">
            <div className="flex items-center gap-2.5">
              <SlidersHorizontal className="h-5 w-5 text-amber-600 dark:text-pink-400" />
              <h2 className="text-base font-semibold text-slate-900 dark:text-white">
                Lockout Threshold Controls
              </h2>
            </div>
            <p className="mt-1 text-sm text-slate-600 dark:text-slate-300">
              {isAdmin
                ? 'Configure brute-force lockout limits enforced across all login endpoints.'
                : 'Active brute-force thresholds managed by workspace administrators.'}
            </p>

            <form onSubmit={handleSaveSettings} className="mt-4 space-y-4">
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div>
                  <label className="mb-1.5 block text-xs font-medium text-slate-700 dark:text-slate-300">
                    Failed attempts limit
                  </label>
                  <select
                    disabled={!isAdmin}
                    value={settings.maxFailedAttempts}
                    onChange={(e) =>
                      setSettings((prev) => ({
                        ...prev,
                        maxFailedAttempts: Number(e.target.value),
                      }))
                    }
                    className="h-12 w-full rounded-xl border border-slate-300 bg-white px-3 text-sm font-medium text-slate-900 disabled:opacity-60 dark:border-white/15 dark:bg-[#090A0F] dark:text-white"
                  >
                    <option value={3}>3 attempts</option>
                    <option value={5}>5 attempts</option>
                    <option value={8}>8 attempts</option>
                    <option value={10}>10 attempts</option>
                  </select>
                </div>

                <div>
                  <label className="mb-1.5 block text-xs font-medium text-slate-700 dark:text-slate-300">
                    Lockout duration
                  </label>
                  <select
                    disabled={!isAdmin}
                    value={settings.lockoutDurationMinutes}
                    onChange={(e) =>
                      setSettings((prev) => ({
                        ...prev,
                        lockoutDurationMinutes: Number(e.target.value),
                      }))
                    }
                    className="h-12 w-full rounded-xl border border-slate-300 bg-white px-3 text-sm font-medium text-slate-900 disabled:opacity-60 dark:border-white/15 dark:bg-[#090A0F] dark:text-white"
                  >
                    <option value={1}>1 minute</option>
                    <option value={5}>5 minutes</option>
                    <option value={15}>15 minutes</option>
                    <option value={30}>30 minutes</option>
                  </select>
                </div>
              </div>

              {isAdmin && (
                <button
                  type="submit"
                  disabled={savingPolicy}
                  className="min-h-[48px] w-full rounded-xl bg-slate-900 px-5 text-xs font-semibold text-amber-400 hover:bg-slate-800 dark:bg-pink-600 dark:text-white dark:hover:bg-pink-500"
                >
                  {savingPolicy ? 'Saving policy...' : 'Save Lockout Policy'}
                </button>
              )}
            </form>
          </div>

          <div className="rounded-2xl border border-slate-200 bg-[#F8FAFC] p-5 sm:p-6 dark:border-white/10 dark:bg-[#121520]">
            <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
              Cryptographic Specification
            </h3>
            {policySpec ? (
              <dl className="mt-3 divide-y divide-slate-200 border-t border-slate-200 text-xs dark:divide-white/10 dark:border-white/10">
                <div className="py-2.5">
                  <dt className="text-slate-500 dark:text-slate-400">Password Key Derivation</dt>
                  <dd className="mt-0.5 font-mono text-slate-900 dark:text-sky-300">
                    {policySpec.passwordHashing}
                  </dd>
                </div>
                <div className="py-2.5">
                  <dt className="text-slate-500 dark:text-slate-400">TOTP Standard</dt>
                  <dd className="mt-0.5 font-mono text-slate-900 dark:text-sky-300">
                    {policySpec.totpStandard}
                  </dd>
                </div>
                <div className="py-2.5">
                  <dt className="text-slate-500 dark:text-slate-400">Session Tokens</dt>
                  <dd className="mt-0.5 font-mono text-slate-900 dark:text-sky-300">
                    {policySpec.sessionTokens}
                  </dd>
                </div>
                <div className="py-2.5">
                  <dt className="text-slate-500 dark:text-slate-400">Lockout Protection</dt>
                  <dd className="mt-0.5 font-mono text-slate-900 dark:text-pink-300">
                    {policySpec.lockoutProtection}
                  </dd>
                </div>
              </dl>
            ) : (
              <div className="mt-4 space-y-2">
                {Array.from({ length: 3 }).map((_, idx) => (
                  <div
                    key={idx}
                    className="h-8 animate-pulse rounded bg-slate-200 dark:bg-white/10"
                  />
                ))}
              </div>
            )}
          </div>
        </section>
      </div>

      {/* Admin Controls: One-Tap Account Unlock */}
      {isAdmin && (
        <section className="rounded-2xl border border-slate-200 bg-[#F8FAFC] p-5 sm:p-6 dark:border-white/10 dark:bg-[#121520]">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2.5">
              <Shield className="h-5 w-5 text-amber-600 dark:text-pink-400" />
              <div>
                <h2 className="text-base font-semibold text-slate-900 dark:text-white">
                  Admin Account Access Controls
                </h2>
                <p className="text-xs text-slate-600 dark:text-slate-300">
                  Monitor failed attempts and unlock brute-force locked accounts with one tap.
                </p>
              </div>
            </div>
          </div>

          <div className="mt-4 divide-y divide-slate-200 border-t border-slate-200 dark:divide-white/10 dark:border-white/10">
            {adminUsers.map((account) => {
              const isLocked = Boolean(account.lockedUntil && account.lockedUntil > Date.now());
              return (
                <div
                  key={account.id}
                  className="flex flex-col gap-3 py-3.5 sm:flex-row sm:items-center sm:justify-between"
                >
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-medium text-sm text-slate-900 dark:text-white">
                        {account.fullName}
                      </span>
                      <span className="text-xs text-slate-500 dark:text-slate-400">
                        {account.role === 'admin' ? 'Admin' : 'User'}
                      </span>
                      {isLocked ? (
                        <span className="rounded-md bg-rose-100 px-2 py-0.5 text-[11px] font-semibold text-rose-800 dark:bg-rose-500/20 dark:text-rose-300">
                          Locked
                        </span>
                      ) : (
                        <span className="rounded-md bg-emerald-100 px-2 py-0.5 text-[11px] font-semibold text-emerald-800 dark:bg-emerald-500/15 dark:text-emerald-300">
                          Active
                        </span>
                      )}
                    </div>
                    <p className="mt-0.5 truncate font-mono text-xs text-slate-600 dark:text-slate-400 tabular-nums">
                      {account.email} · {account.failedLoginAttempts} failed attempt(s)
                    </p>
                  </div>

                  {isLocked && (
                    <button
                      type="button"
                      disabled={unlockingId === account.id}
                      onClick={() => void handleUnlockUser(account.id)}
                      className="inline-flex min-h-[44px] items-center justify-center gap-1.5 rounded-xl bg-slate-900 px-4 text-xs font-semibold text-amber-400 hover:bg-slate-800 dark:bg-pink-600 dark:text-white dark:hover:bg-pink-500 whitespace-nowrap shrink-0"
                    >
                      <LockOpen className="h-3.5 w-3.5" />
                      <span>
                        {unlockingId === account.id ? 'Unlocking...' : 'Unlock Account'}
                      </span>
                    </button>
                  )}
                </div>
              );
            })}
          </div>
        </section>
      )}
    </div>
  );
}
