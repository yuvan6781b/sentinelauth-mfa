import { useEffect, useState, type FormEvent } from 'react';
import {
  AlertCircle,
  Check,
  Copy,
  Download,
  KeyRound,
  Mail,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Smartphone,
} from 'lucide-react';
import { useAuth } from '../../context/AuthContext';
import { ApiError, mfaApi } from '../../services/api';
import type { TotpSetupData } from '../../types/auth';
import { OtpDigitInput } from '../ui/OtpDigitInput';
import { QrCodeMatrix } from '../ui/QrCodeMatrix';
import { TotpCountdownRing } from '../ui/TotpCountdownRing';

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

function decodeBase32Client(input: string): Uint8Array {
  const cleaned = input.toUpperCase().replace(/=+$/, '').replace(/\s+/g, '');
  let bits = 0;
  let value = 0;
  const out: number[] = [];

  for (const ch of cleaned) {
    const idx = BASE32_ALPHABET.indexOf(ch);
    if (idx === -1) continue;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  return new Uint8Array(out);
}

async function computeWebCryptoTotp(secret: string): Promise<{ code: string; secondsLeft: number }> {
  const nowSec = Math.floor(Date.now() / 1000);
  const step = Math.floor(nowSec / 30);
  const secondsLeft = 30 - (nowSec % 30);

  const counter = new ArrayBuffer(8);
  const view = new DataView(counter);
  view.setUint32(0, Math.floor(step / 0x100000000), false);
  view.setUint32(4, step >>> 0, false);

  const keyBytes = decodeBase32Client(secret);
  const cryptoKey = await window.crypto.subtle.importKey(
    'raw',
    keyBytes.buffer as ArrayBuffer,
    { name: 'HMAC', hash: 'SHA-1' },
    false,
    ['sign']
  );

  const sig = new Uint8Array(await window.crypto.subtle.sign('HMAC', cryptoKey, counter));
  const offset = sig[sig.length - 1] & 0x0f;
  const binary =
    ((sig[offset] & 0x7f) << 24) |
    ((sig[offset + 1] & 0xff) << 16) |
    ((sig[offset + 2] & 0xff) << 8) |
    (sig[offset + 3] & 0xff);

  return {
    code: String(binary % 1_000_000).padStart(6, '0'),
    secondsLeft,
  };
}

export function MfaSettingsView() {
  const { token, user, updateUser } = useAuth();

  const [setupData, setSetupData] = useState<TotpSetupData | null>(null);
  const [totpVerifyCode, setTotpVerifyCode] = useState('');
  const [showSimulator, setShowSimulator] = useState(true);
  const [simTotp, setSimTotp] = useState<{ code: string; secondsLeft: number } | null>(null);

  const [showDisableTotp, setShowDisableTotp] = useState(false);
  const [disablePassword, setDisablePassword] = useState('');
  const [disableCode, setDisableCode] = useState('');

  const [showEmailConfirm, setShowEmailConfirm] = useState(false);
  const [emailConfirmPassword, setEmailConfirmPassword] = useState('');

  const [revealedBackupCodes, setRevealedBackupCodes] = useState<string[] | null>(null);
  const [showRegenForm, setShowRegenForm] = useState(false);
  const [regenPassword, setRegenPassword] = useState('');

  const [copiedKey, setCopiedKey] = useState(false);
  const [copiedCodes, setCopiedCodes] = useState(false);
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [successMsg, setSuccessMsg] = useState<string | null>(null);

  useEffect(() => {
    if (!setupData || !showSimulator) {
      setSimTotp(null);
      return;
    }

    let cancelled = false;
    const update = async () => {
      try {
        const res = await computeWebCryptoTotp(setupData.secret);
        if (!cancelled) setSimTotp(res);
      } catch {
        // Ignore browser WebCrypto errors
      }
    };

    void update();
    const timer = window.setInterval(() => void update(), 1000);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [setupData, showSimulator]);

  if (!token || !user) return null;

  const clearFeedback = () => {
    setErrorMsg(null);
    setSuccessMsg(null);
  };

  const handleStartTotpSetup = async () => {
    clearFeedback();
    setBusyAction('totp-setup');
    try {
      const data = await mfaApi.setupTotp(token);
      setSetupData(data);
      setTotpVerifyCode('');
      setShowDisableTotp(false);
    } catch (err) {
      setErrorMsg(err instanceof ApiError ? err.message : 'Unable to start TOTP setup.');
    } finally {
      setBusyAction(null);
    }
  };

  const handleEnableTotp = async (e: FormEvent) => {
    e.preventDefault();
    clearFeedback();
    setBusyAction('totp-enable');
    try {
      const res = await mfaApi.enableTotp(token, totpVerifyCode);
      updateUser(res.user);
      setSetupData(null);
      setTotpVerifyCode('');
      if (res.backupCodes) {
        setRevealedBackupCodes(res.backupCodes);
      }
      setSuccessMsg('Authenticator app (TOTP) is now enabled for your account.');
    } catch (err) {
      setErrorMsg(err instanceof ApiError ? err.message : 'Verification code rejected.');
    } finally {
      setBusyAction(null);
    }
  };

  const handleDisableTotp = async (e: FormEvent) => {
    e.preventDefault();
    clearFeedback();
    setBusyAction('totp-disable');
    try {
      const res = await mfaApi.disableTotp(token, {
        password: disablePassword,
        code: disableCode,
      });
      updateUser(res.user);
      setShowDisableTotp(false);
      setDisablePassword('');
      setDisableCode('');
      setSuccessMsg('Authenticator app factor has been disabled.');
    } catch (err) {
      setErrorMsg(err instanceof ApiError ? err.message : 'Could not disable TOTP.');
    } finally {
      setBusyAction(null);
    }
  };

  const handleToggleEmailMfa = async (e: FormEvent) => {
    e.preventDefault();
    clearFeedback();
    setBusyAction('email-toggle');
    try {
      const nextState = !user.mfa.emailOtpEnabled;
      const res = await mfaApi.toggleEmailMfa(token, {
        password: emailConfirmPassword,
        enabled: nextState,
      });
      updateUser(res.user);
      setShowEmailConfirm(false);
      setEmailConfirmPassword('');
      if (res.backupCodes) {
        setRevealedBackupCodes(res.backupCodes);
      }
      setSuccessMsg(
        nextState ? 'Email OTP verification enabled.' : 'Email OTP verification disabled.'
      );
    } catch (err) {
      setErrorMsg(err instanceof ApiError ? err.message : 'Could not update Email OTP setting.');
    } finally {
      setBusyAction(null);
    }
  };

  const handleRegenerateCodes = async (e: FormEvent) => {
    e.preventDefault();
    clearFeedback();
    setBusyAction('regen-codes');
    try {
      const res = await mfaApi.regenerateBackupCodes(token, regenPassword);
      updateUser(res.user);
      setRevealedBackupCodes(res.backupCodes);
      setShowRegenForm(false);
      setRegenPassword('');
      setSuccessMsg('Generated 8 fresh single-use recovery codes. Store them safely.');
    } catch (err) {
      setErrorMsg(err instanceof ApiError ? err.message : 'Unable to regenerate recovery codes.');
    } finally {
      setBusyAction(null);
    }
  };

  const copySecret = async (secret: string) => {
    await navigator.clipboard.writeText(secret);
    setCopiedKey(true);
    window.setTimeout(() => setCopiedKey(false), 2000);
  };

  const copyAllBackupCodes = async (codes: string[]) => {
    await navigator.clipboard.writeText(codes.join('\n'));
    setCopiedCodes(true);
    window.setTimeout(() => setCopiedCodes(false), 2000);
  };

  const downloadBackupCodes = (codes: string[]) => {
    const content = [
      'SentinelAuth Recovery Backup Codes',
      `Account: ${user.email}`,
      `Generated: ${new Date().toISOString()}`,
      '',
      'Each code can be used once if your primary MFA device is unavailable:',
      ...codes.map((c, idx) => `${idx + 1}. ${c}`),
    ].join('\n');

    const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = 'sentinel-auth-recovery-codes.txt';
    link.click();
    URL.revokeObjectURL(url);
  };

  const activeFactorCount = Number(user.mfa.totpEnabled) + Number(user.mfa.emailOtpEnabled);

  return (
    <div className="space-y-6">
      {/* Top Posture Metrics */}
      <div className="grid grid-cols-2 gap-3 sm:gap-4 lg:grid-cols-4">
        <div className="rounded-2xl border border-slate-200 bg-[#F8FAFC] p-4 sm:p-5 dark:border-white/10 dark:bg-[#121520]">
          <p className="text-xs font-medium text-slate-500 dark:text-slate-400">
            Protection status
          </p>
          <div className="mt-2 flex items-center gap-2">
            {user.mfa.mfaConfigured ? (
              <span className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-100 px-2.5 py-1 text-xs font-semibold text-emerald-800 dark:bg-emerald-500/15 dark:text-emerald-300">
                <ShieldCheck className="h-4 w-4 shrink-0" />
                <span>Protected</span>
              </span>
            ) : (
              <span className="inline-flex items-center gap-1.5 rounded-lg bg-amber-100 px-2.5 py-1 text-xs font-semibold text-amber-900 dark:bg-pink-500/15 dark:text-pink-300">
                <ShieldAlert className="h-4 w-4 shrink-0" />
                <span>Password Only</span>
              </span>
            )}
          </div>
        </div>

        <div className="rounded-2xl border border-slate-200 bg-[#F8FAFC] p-4 sm:p-5 dark:border-white/10 dark:bg-[#121520]">
          <p className="text-xs font-medium text-slate-500 dark:text-slate-400">
            Enrolled factors
          </p>
          <p className="mt-2 font-mono text-xl font-semibold text-slate-900 dark:text-sky-400 tabular-nums">
            {activeFactorCount}/2
          </p>
        </div>

        <div className="rounded-2xl border border-slate-200 bg-[#F8FAFC] p-4 sm:p-5 dark:border-white/10 dark:bg-[#121520]">
          <p className="text-xs font-medium text-slate-500 dark:text-slate-400">
            Backup codes
          </p>
          <p className="mt-2 font-mono text-xl font-semibold text-slate-900 dark:text-pink-400 tabular-nums">
            {user.mfa.backupCodesRemaining}
          </p>
        </div>

        <div className="rounded-2xl border border-slate-200 bg-[#F8FAFC] p-4 sm:p-5 dark:border-white/10 dark:bg-[#121520]">
          <p className="text-xs font-medium text-slate-500 dark:text-slate-400">Account role</p>
          <p className="mt-2 text-lg font-semibold text-slate-900 dark:text-white">
            {user.role === 'admin' ? 'Admin' : 'User'}
          </p>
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

      {successMsg && (
        <div
          role="status"
          className="flex items-start gap-3 rounded-xl border border-emerald-300 bg-emerald-50 px-4 py-3 text-sm text-emerald-900 dark:border-emerald-500/40 dark:bg-emerald-500/10 dark:text-emerald-200"
        >
          <Check className="mt-0.5 h-4 w-4 shrink-0 text-emerald-600 dark:text-emerald-400" />
          <span>{successMsg}</span>
        </div>
      )}

      {revealedBackupCodes && (
        <section className="rounded-2xl border border-amber-400 bg-amber-50 p-5 sm:p-6 dark:border-pink-500/40 dark:bg-[#121520]">
          <div className="flex flex-wrap items-start justify-between gap-4">
            <div>
              <h2 className="text-base font-semibold text-slate-900 dark:text-white">
                Save your single-use emergency backup codes
              </h2>
              <p className="mt-1 text-sm text-slate-700 dark:text-slate-300">
                Displayed once and stored as salted SHA-256 hashes on the server.
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={() => void copyAllBackupCodes(revealedBackupCodes)}
                className="inline-flex min-h-[44px] items-center gap-1.5 rounded-xl border border-slate-300 bg-white px-3.5 text-xs font-semibold text-slate-900 hover:bg-slate-100 dark:border-white/15 dark:bg-[#090A0F] dark:text-white whitespace-nowrap"
              >
                <Copy className="h-3.5 w-3.5" />
                <span>{copiedCodes ? 'Copied' : 'Copy All'}</span>
              </button>
              <button
                type="button"
                onClick={() => downloadBackupCodes(revealedBackupCodes)}
                className="inline-flex min-h-[44px] items-center gap-1.5 rounded-xl bg-slate-900 px-3.5 text-xs font-semibold text-amber-400 hover:bg-slate-800 dark:bg-blue-600 dark:text-white dark:hover:bg-blue-500 whitespace-nowrap"
              >
                <Download className="h-3.5 w-3.5" />
                <span>Download .txt</span>
              </button>
            </div>
          </div>

          <div className="mt-4 grid grid-cols-2 gap-2.5 sm:grid-cols-4">
            {revealedBackupCodes.map((code) => (
              <div
                key={code}
                className="rounded-xl border border-amber-300 bg-white px-3 py-2.5 text-center font-mono text-sm font-semibold tracking-wider text-slate-900 dark:border-white/15 dark:bg-[#090A0F] dark:text-pink-300 tabular-nums"
              >
                {code}
              </div>
            ))}
          </div>

          <div className="mt-4 flex justify-end">
            <button
              type="button"
              onClick={() => setRevealedBackupCodes(null)}
              className="min-h-[40px] text-xs font-semibold text-slate-800 underline dark:text-sky-400"
            >
              I have stored these codes securely
            </button>
          </div>
        </section>
      )}

      {/* Factor 1: Authenticator App (TOTP) */}
      <section className="rounded-2xl border border-slate-200 bg-[#F8FAFC] p-5 sm:p-6 dark:border-white/10 dark:bg-[#121520]">
        <div className="flex flex-col gap-4 sm:flex-row sm:items-start sm:justify-between">
          <div className="flex items-start gap-3.5">
            <div className="flex h-11 w-11 shrink-0 items-center justify-center rounded-xl border border-slate-200 bg-white text-amber-600 dark:border-white/10 dark:bg-[#090A0F] dark:text-sky-400">
              <Smartphone className="h-5 w-5" />
            </div>
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <h2 className="text-base font-semibold text-slate-900 dark:text-white">
                  Authenticator App (TOTP)
                </h2>
                <span className="text-xs font-medium text-slate-600 dark:text-slate-400">
                  {user.mfa.totpEnabled ? 'Active · RFC 6238' : 'Not enrolled'}
                </span>
              </div>
              <p className="mt-1 max-w-2xl text-sm text-slate-600 dark:text-slate-300">
                Compatible with Google Authenticator, Apple Passwords, and Authy on iOS &amp;
                Android.
              </p>
            </div>
          </div>

          <div className="shrink-0">
            {!user.mfa.totpEnabled && !setupData && (
              <button
                type="button"
                onClick={handleStartTotpSetup}
                disabled={busyAction === 'totp-setup'}
                className="min-h-[48px] w-full rounded-xl bg-slate-900 px-5 text-xs font-semibold text-amber-400 hover:bg-slate-800 sm:w-auto dark:bg-blue-600 dark:text-white dark:hover:bg-blue-500 whitespace-nowrap"
              >
                {busyAction === 'totp-setup' ? 'Preparing QR...' : 'Set Up Authenticator'}
              </button>
            )}

            {user.mfa.totpEnabled && !showDisableTotp && (
              <button
                type="button"
                onClick={() => {
                  clearFeedback();
                  setShowDisableTotp(true);
                }}
                className="min-h-[48px] w-full rounded-xl border border-slate-300 bg-white px-4 text-xs font-semibold text-slate-800 hover:bg-slate-100 sm:w-auto dark:border-white/15 dark:bg-[#090A0F] dark:text-slate-200 dark:hover:bg-white/10 whitespace-nowrap"
              >
                Disable TOTP
              </button>
            )}
          </div>
        </div>

        {/* TOTP QR Enrollment Wizard */}
        {setupData && (
          <div className="mt-6 border-t border-slate-200 pt-6 dark:border-white/10">
            <div className="grid grid-cols-1 gap-8 lg:grid-cols-12">
              <div className="flex flex-col items-start gap-4 lg:col-span-5">
                <QrCodeMatrix value={setupData.otpauthUri} />
                <div className="w-full">
                  <p className="text-xs font-medium text-slate-600 dark:text-slate-400">
                    Manual Base32 setup key
                  </p>
                  <div className="mt-1.5 flex items-center gap-2">
                    <code className="flex-1 truncate rounded-xl border border-slate-200 bg-white px-3 py-2.5 font-mono text-xs text-slate-900 dark:border-white/15 dark:bg-[#090A0F] dark:text-sky-300">
                      {setupData.secret}
                    </code>
                    <button
                      type="button"
                      onClick={() => void copySecret(setupData.secret)}
                      className="inline-flex min-h-[44px] items-center gap-1.5 rounded-xl border border-slate-300 bg-white px-3.5 text-xs font-medium text-slate-800 hover:bg-slate-100 dark:border-white/15 dark:bg-[#090A0F] dark:text-slate-200 whitespace-nowrap"
                    >
                      <Copy className="h-3.5 w-3.5" />
                      <span>{copiedKey ? 'Copied' : 'Copy'}</span>
                    </button>
                  </div>
                </div>
              </div>

              <div className="space-y-5 lg:col-span-7">
                <div>
                  <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
                    Scan QR code &amp; confirm 6-digit token
                  </h3>
                  <p className="mt-1 text-sm text-slate-600 dark:text-slate-300">
                    Scan with your mobile authenticator or tap the live test token below to activate
                    TOTP protection.
                  </p>
                </div>

                <form onSubmit={handleEnableTotp} className="space-y-4">
                  <OtpDigitInput value={totpVerifyCode} onChange={setTotpVerifyCode} />
                  <div className="flex flex-wrap items-center gap-3">
                    <button
                      type="submit"
                      disabled={busyAction === 'totp-enable' || totpVerifyCode.length !== 6}
                      className="min-h-[48px] rounded-xl bg-slate-900 px-5 text-xs font-semibold text-amber-400 hover:bg-slate-800 disabled:bg-slate-300 disabled:text-slate-500 dark:bg-blue-600 dark:text-white dark:hover:bg-blue-500 dark:disabled:bg-white/10 whitespace-nowrap"
                    >
                      {busyAction === 'totp-enable' ? 'Verifying...' : 'Verify & Activate TOTP'}
                    </button>
                    <button
                      type="button"
                      onClick={() => setSetupData(null)}
                      className="min-h-[48px] rounded-xl border border-slate-300 bg-white px-4 text-xs font-semibold text-slate-700 hover:bg-slate-100 dark:border-white/15 dark:bg-[#090A0F] dark:text-slate-200 whitespace-nowrap"
                    >
                      Cancel
                    </button>
                  </div>
                </form>

                {/* Live RFC 6238 Test Helper with 30s Countdown Ring */}
                <div className="border-t border-slate-200 pt-4 dark:border-white/10">
                  <div className="flex items-center justify-between">
                    <button
                      type="button"
                      onClick={() => setShowSimulator((prev) => !prev)}
                      className="text-xs font-semibold text-amber-700 hover:underline dark:text-sky-400"
                    >
                      {showSimulator
                        ? 'Hide live RFC 6238 test code helper'
                        : 'Show live RFC 6238 test code helper'}
                    </button>
                  </div>

                  {showSimulator && simTotp && (
                    <div className="mt-3 flex items-center justify-between gap-3 rounded-xl border border-slate-200 bg-white p-3.5 dark:border-white/15 dark:bg-[#090A0F]">
                      <div className="flex items-center gap-3">
                        <TotpCountdownRing secondsLeft={simTotp.secondsLeft} />
                        <div>
                          <p className="text-xs font-semibold text-slate-900 dark:text-white">
                            Live TOTP Token
                          </p>
                          <p className="text-xs text-slate-500 dark:text-slate-400">
                            Tap code to auto-fill
                          </p>
                        </div>
                      </div>
                      <button
                        type="button"
                        onClick={() => setTotpVerifyCode(simTotp.code)}
                        className="min-h-[44px] rounded-xl border border-amber-500/40 bg-amber-50 px-4 font-mono text-base font-bold tracking-widest text-slate-900 hover:bg-amber-100 dark:border-sky-400/40 dark:bg-blue-600/20 dark:text-sky-300 dark:hover:bg-blue-600/30 tabular-nums"
                      >
                        {simTotp.code}
                      </button>
                    </div>
                  )}
                </div>
              </div>
            </div>
          </div>
        )}

        {/* Disable TOTP Form */}
        {showDisableTotp && (
          <form
            onSubmit={handleDisableTotp}
            className="mt-6 border-t border-slate-200 pt-5 dark:border-white/10"
          >
            <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
              Confirm credentials to disable TOTP
            </h3>
            <div className="mt-3 grid grid-cols-1 gap-3 sm:grid-cols-2">
              <input
                type="password"
                required
                value={disablePassword}
                onChange={(e) => setDisablePassword(e.target.value)}
                placeholder="Current password"
                className="h-12 rounded-xl border border-slate-300 bg-white px-3.5 text-sm text-slate-900 focus:border-amber-500 focus:outline-none dark:border-white/15 dark:bg-[#090A0F] dark:text-white"
              />
              <input
                type="text"
                required
                value={disableCode}
                onChange={(e) => setDisableCode(e.target.value)}
                placeholder="Current 6-digit TOTP or backup code"
                className="h-12 rounded-xl border border-slate-300 bg-white px-3.5 font-mono text-sm text-slate-900 focus:border-amber-500 focus:outline-none dark:border-white/15 dark:bg-[#090A0F] dark:text-white"
              />
            </div>
            <div className="mt-3 flex items-center gap-2">
              <button
                type="submit"
                disabled={busyAction === 'totp-disable'}
                className="min-h-[44px] rounded-xl bg-rose-600 px-4 text-xs font-semibold text-white hover:bg-rose-700 whitespace-nowrap"
              >
                {busyAction === 'totp-disable' ? 'Disabling...' : 'Confirm Disable'}
              </button>
              <button
                type="button"
                onClick={() => setShowDisableTotp(false)}
                className="min-h-[44px] rounded-xl border border-slate-300 bg-white px-4 text-xs font-semibold text-slate-700 dark:border-white/15 dark:bg-[#090A0F] dark:text-slate-200 whitespace-nowrap"
              >
                Cancel
              </button>
            </div>
          </form>
        )}
      </section>

      {/* Factor 2: Email One-Time Passcode */}
      <section className="rounded-2xl border border-slate-200 bg-[#F8FAFC] p-5 sm:p-6 dark:border-white/10 dark:bg-[#121520]">
        <div className="flex flex-col gap-4 sm:flex-row sm:items-start sm:justify-between">
          <div className="flex items-start gap-3.5">
            <div className="flex h-11 w-11 shrink-0 items-center justify-center rounded-xl border border-slate-200 bg-white text-amber-600 dark:border-white/10 dark:bg-[#090A0F] dark:text-pink-400">
              <Mail className="h-5 w-5" />
            </div>
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <h2 className="text-base font-semibold text-slate-900 dark:text-white">
                  Email One-Time Passcode (OTP)
                </h2>
                <span className="text-xs font-medium text-slate-600 dark:text-slate-400">
                  {user.mfa.emailOtpEnabled ? 'Active · 3m expiry' : 'Not enabled'}
                </span>
              </div>
              <p className="mt-1 max-w-2xl text-sm text-slate-600 dark:text-slate-300">
                Receive a 6-digit verification code (180-second validity) at{' '}
                <span className="font-medium text-slate-900 dark:text-white">{user.email}</span>{' '}
                during sign-in challenges. If SMTP isn&apos;t configured, codes appear right inside
                the Live Sandbox Inbox for easy testing.
              </p>
            </div>
          </div>

          {!showEmailConfirm && (
            <button
              type="button"
              onClick={() => {
                clearFeedback();
                setShowEmailConfirm(true);
              }}
              className={`min-h-[48px] w-full rounded-xl px-5 text-xs font-semibold sm:w-auto whitespace-nowrap ${
                user.mfa.emailOtpEnabled
                  ? 'border border-slate-300 bg-white text-slate-800 hover:bg-slate-100 dark:border-white/15 dark:bg-[#090A0F] dark:text-slate-200'
                  : 'bg-slate-900 text-amber-400 hover:bg-slate-800 dark:bg-blue-600 dark:text-white dark:hover:bg-blue-500'
              }`}
            >
              {user.mfa.emailOtpEnabled ? 'Disable Email OTP' : 'Enable Email OTP'}
            </button>
          )}
        </div>

        {showEmailConfirm && (
          <form
            onSubmit={handleToggleEmailMfa}
            className="mt-5 border-t border-slate-200 pt-5 dark:border-white/10"
          >
            <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
              Confirm password to {user.mfa.emailOtpEnabled ? 'disable' : 'enable'} Email OTP
            </label>
            <div className="mt-2 flex flex-wrap items-center gap-2">
              <input
                type="password"
                required
                value={emailConfirmPassword}
                onChange={(e) => setEmailConfirmPassword(e.target.value)}
                placeholder="Current password"
                className="h-12 w-full max-w-xs rounded-xl border border-slate-300 bg-white px-3.5 text-sm text-slate-900 focus:border-amber-500 focus:outline-none dark:border-white/15 dark:bg-[#090A0F] dark:text-white"
              />
              <button
                type="submit"
                disabled={busyAction === 'email-toggle'}
                className="min-h-[48px] rounded-xl bg-slate-900 px-5 text-xs font-semibold text-amber-400 hover:bg-slate-800 dark:bg-blue-600 dark:text-white whitespace-nowrap"
              >
                {busyAction === 'email-toggle' ? 'Saving...' : 'Confirm'}
              </button>
              <button
                type="button"
                onClick={() => setShowEmailConfirm(false)}
                className="min-h-[48px] rounded-xl border border-slate-300 bg-white px-4 text-xs font-semibold text-slate-700 dark:border-white/15 dark:bg-[#090A0F] dark:text-slate-200 whitespace-nowrap"
              >
                Cancel
              </button>
            </div>
          </form>
        )}
      </section>

      {/* Factor 3: Emergency Recovery Backup Codes */}
      <section className="rounded-2xl border border-slate-200 bg-[#F8FAFC] p-5 sm:p-6 dark:border-white/10 dark:bg-[#121520]">
        <div className="flex flex-col gap-4 sm:flex-row sm:items-start sm:justify-between">
          <div className="flex items-start gap-3.5">
            <div className="flex h-11 w-11 shrink-0 items-center justify-center rounded-xl border border-slate-200 bg-white text-amber-600 dark:border-white/10 dark:bg-[#090A0F] dark:text-pink-400">
              <KeyRound className="h-5 w-5" />
            </div>
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <h2 className="text-base font-semibold text-slate-900 dark:text-white">
                  Emergency Recovery Backup Codes
                </h2>
                <span className="font-mono text-xs font-semibold text-amber-700 dark:text-pink-400 tabular-nums">
                  {user.mfa.backupCodesRemaining} unused
                </span>
              </div>
              <p className="mt-1 max-w-2xl text-sm text-slate-600 dark:text-slate-300">
                Single-use 8-character recovery codes issued at sign-up. Regenerating immediately
                invalidates previous unused codes.
              </p>
            </div>
          </div>

          {!showRegenForm && (
            <button
              type="button"
              onClick={() => {
                clearFeedback();
                setShowRegenForm(true);
              }}
              className="inline-flex min-h-[48px] w-full items-center justify-center gap-1.5 rounded-xl border border-slate-300 bg-white px-4 text-xs font-semibold text-slate-800 hover:bg-slate-100 sm:w-auto dark:border-white/15 dark:bg-[#090A0F] dark:text-slate-200 whitespace-nowrap"
            >
              <RefreshCw className="h-3.5 w-3.5" />
              <span>Regenerate Codes</span>
            </button>
          )}
        </div>

        {showRegenForm && (
          <form
            onSubmit={handleRegenerateCodes}
            className="mt-5 border-t border-slate-200 pt-5 dark:border-white/10"
          >
            <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
              Confirm current password to issue 8 fresh recovery codes
            </label>
            <div className="mt-2 flex flex-wrap items-center gap-2">
              <input
                type="password"
                required
                value={regenPassword}
                onChange={(e) => setRegenPassword(e.target.value)}
                placeholder="Current password"
                className="h-12 w-full max-w-xs rounded-xl border border-slate-300 bg-white px-3.5 text-sm text-slate-900 focus:border-amber-500 focus:outline-none dark:border-white/15 dark:bg-[#090A0F] dark:text-white"
              />
              <button
                type="submit"
                disabled={busyAction === 'regen-codes'}
                className="min-h-[48px] rounded-xl bg-slate-900 px-5 text-xs font-semibold text-amber-400 hover:bg-slate-800 dark:bg-blue-600 dark:text-white whitespace-nowrap"
              >
                {busyAction === 'regen-codes' ? 'Generating...' : 'Generate 8 Codes'}
              </button>
              <button
                type="button"
                onClick={() => setShowRegenForm(false)}
                className="min-h-[48px] rounded-xl border border-slate-300 bg-white px-4 text-xs font-semibold text-slate-700 dark:border-white/15 dark:bg-[#090A0F] dark:text-slate-200 whitespace-nowrap"
              >
                Cancel
              </button>
            </div>
          </form>
        )}
      </section>
    </div>
  );
}
