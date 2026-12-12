import { useEffect, useState, type FormEvent } from 'react';
import {
  AlertCircle,
  ArrowLeft,
  Check,
  Eye,
  EyeOff,
  Inbox,
  KeyRound,
  Lock,
  Mail,
  ShieldCheck,
  Smartphone,
  Unlock,
  UserCheck,
} from 'lucide-react';
import { useAuth } from '../../context/AuthContext';
import { ApiError, authApi } from '../../services/api';
import type { MfaMethod, SandboxEmail, UserRole } from '../../types/auth';
import { checkPasswordPolicy } from '../../utils/passwordPolicy';
import { OtpDigitInput } from '../ui/OtpDigitInput';
import { PWAInstallButton } from '../ui/PWAInstallButton';
import { ThemeSwitcher } from '../ui/ThemeSwitcher';
import { TotpCountdownRing } from '../ui/TotpCountdownRing';

type AuthMode = 'login' | 'register';

const METHOD_LABELS: Record<MfaMethod, string> = {
  totp: 'Authenticator',
  email_otp: 'Email OTP',
  backup_code: 'Backup Code',
};

export function AuthPortal() {
  const {
    login,
    register,
    verifyMfa,
    mfaChallenge,
    cancelMfaChallenge,
    signedOutAlert,
    dismissSignedOutAlert,
  } = useAuth();

  const [mode, setMode] = useState<AuthMode>('login');
  const [fullName, setFullName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [role, setRole] = useState<UserRole>('member');
  const [showPassword, setShowPassword] = useState(false);

  const [selectedMfaMethod, setSelectedMfaMethod] = useState<MfaMethod>('totp');
  const [otpCode, setOtpCode] = useState('');
  const [backupCode, setBackupCode] = useState('');
  const [emailSentTo, setEmailSentTo] = useState<string | null>(null);
  const [emailDeliveryMessage, setEmailDeliveryMessage] = useState<string | null>(null);
  const [emailOtpExpiresAt, setEmailOtpExpiresAt] = useState<number | null>(null);
  const [emailOtpRemainingSec, setEmailOtpRemainingSec] = useState(0);
  const [sandboxEmails, setSandboxEmails] = useState<SandboxEmail[]>([]);
  const [showSimulatedInbox, setShowSimulatedInbox] = useState(true);
  const [challengeRemainingSec, setChallengeRemainingSec] = useState(0);
  const [totpSecondsLeft, setTotpSecondsLeft] = useState(() => 30 - (Math.floor(Date.now() / 1000) % 30));

  const [lockedUntil, setLockedUntil] = useState<number | null>(null);
  const [lockRemainingSec, setLockRemainingSec] = useState(0);
  const [submitting, setSubmitting] = useState(false);
  const [fillingDemo, setFillingDemo] = useState<UserRole | null>(null);
  const [sendingEmailOtp, setSendingEmailOtp] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [emailConflict, setEmailConflict] = useState(false);
  const [demoNotice, setDemoNotice] = useState<string | null>(null);

  // Admin role unlock state during Sign Up
  const [adminUnlocked, setAdminUnlocked] = useState(false);
  const [adminGrantToken, setAdminGrantToken] = useState<string | null>(null);
  const [showAdminPasscodePrompt, setShowAdminPasscodePrompt] = useState(false);
  const [adminPasscodeConfigured, setAdminPasscodeConfigured] = useState<boolean | null>(null);
  const [adminPasscodeInput, setAdminPasscodeInput] = useState('');
  const [adminPasscodeConfirm, setAdminPasscodeConfirm] = useState('');
  const [showAdminPasscode, setShowAdminPasscode] = useState(false);
  const [verifyingAdminPasscode, setVerifyingAdminPasscode] = useState(false);
  const [adminPasscodeError, setAdminPasscodeError] = useState<string | null>(null);
  const [adminUnlockNotice, setAdminUnlockNotice] = useState<string | null>(null);

  const policy = checkPasswordPolicy(password.trim());

  // Sync default MFA tab when challenge starts
  useEffect(() => {
    if (mfaChallenge && mfaChallenge.availableMethods.length > 0) {
      setSelectedMfaMethod(mfaChallenge.availableMethods[0]);
      setOtpCode('');
      setBackupCode('');
      setEmailSentTo(null);
      setEmailDeliveryMessage(null);
      setEmailOtpExpiresAt(null);
      setSandboxEmails([]);
      setShowSimulatedInbox(true);
      setErrorMsg(null);
    }
  }, [mfaChallenge]);

  // 30-second TOTP countdown ring ticker
  useEffect(() => {
    const timer = window.setInterval(() => {
      setTotpSecondsLeft(30 - (Math.floor(Date.now() / 1000) % 30));
    }, 1000);
    return () => window.clearInterval(timer);
  }, []);

  // Countdown timer for active MFA challenge
  useEffect(() => {
    if (!mfaChallenge) {
      setChallengeRemainingSec(0);
      return;
    }

    const tick = () => {
      const diff = Math.max(0, Math.ceil((mfaChallenge.challengeExpiresAt - Date.now()) / 1000));
      setChallengeRemainingSec(diff);
    };

    tick();
    const timer = window.setInterval(tick, 1000);
    return () => window.clearInterval(timer);
  }, [mfaChallenge]);

  // 3-minute Email OTP countdown
  useEffect(() => {
    if (!emailOtpExpiresAt) {
      setEmailOtpRemainingSec(0);
      return;
    }

    const tick = () => {
      setEmailOtpRemainingSec(Math.max(0, Math.ceil((emailOtpExpiresAt - Date.now()) / 1000)));
    };

    tick();
    const timer = window.setInterval(tick, 1000);
    return () => window.clearInterval(timer);
  }, [emailOtpExpiresAt]);

  // Countdown timer for temporary account lockout
  useEffect(() => {
    if (!lockedUntil) {
      setLockRemainingSec(0);
      return;
    }

    const tick = () => {
      const diff = Math.max(0, Math.ceil((lockedUntil - Date.now()) / 1000));
      setLockRemainingSec(diff);
      if (diff === 0) {
        setLockedUntil(null);
      }
    };

    tick();
    const timer = window.setInterval(tick, 1000);
    return () => window.clearInterval(timer);
  }, [lockedUntil]);

  const switchMode = (nextMode: AuthMode) => {
    setMode(nextMode);
    setErrorMsg(null);
    setEmailConflict(false);
    setDemoNotice(null);
    setLockedUntil(null);
    setRole('member');
    setAdminUnlocked(false);
    setAdminGrantToken(null);
    setShowAdminPasscodePrompt(false);
    setAdminPasscodeInput('');
    setAdminPasscodeConfirm('');
    setShowAdminPasscode(false);
    setAdminPasscodeError(null);
    setAdminUnlockNotice(null);
  };

  const handleAdminRoleClick = async () => {
    if (adminUnlocked && adminGrantToken) {
      setRole('admin');
      setShowAdminPasscodePrompt(false);
      setAdminPasscodeError(null);
      return;
    }

    setAdminPasscodeError(null);
    setAdminUnlockNotice(null);
    setShowAdminPasscodePrompt(true);
    try {
      const status = await authApi.getAdminPasscodeStatus();
      setAdminPasscodeConfigured(status.configured);
    } catch {
      setAdminPasscodeConfigured(true);
    }
  };

  const handleVerifyAdminPasscode = async () => {
    setAdminPasscodeError(null);
    const trimmed = adminPasscodeInput.trim();
    if (!trimmed) {
      setAdminPasscodeError('Please enter the admin passcode.');
      return;
    }

    if (adminPasscodeConfigured === false) {
      if (trimmed.length < 4) {
        setAdminPasscodeError('Admin passcode must be at least 4 characters.');
        return;
      }
      if (trimmed !== adminPasscodeConfirm.trim()) {
        setAdminPasscodeError('Admin passcodes do not match.');
        return;
      }
    }

    setVerifyingAdminPasscode(true);
    try {
      const res =
        adminPasscodeConfigured === false
          ? await authApi.setupAdminPasscode(trimmed)
          : await authApi.verifyAdminPasscode(trimmed);

      setAdminGrantToken(res.adminGrantToken);
      setAdminUnlocked(true);
      setAdminPasscodeConfigured(true);
      setShowAdminPasscodePrompt(false);
      setAdminPasscodeInput('');
      setAdminPasscodeConfirm('');
      setShowAdminPasscode(false);
      setAdminUnlockNotice('Admin option enabled. Click Admin above to select it.');
    } catch (err) {
      setAdminPasscodeError(
        err instanceof ApiError ? err.message : 'Unable to verify admin passcode.'
      );
    } finally {
      setVerifyingAdminPasscode(false);
    }
  };

  const handleFillDemo = async (demoRole: UserRole) => {
    setErrorMsg(null);
    setEmailConflict(false);
    setDemoNotice(null);
    setLockedUntil(null);
    setFillingDemo(demoRole);
    try {
      const creds = await authApi.getDemoAccount(demoRole);
      setMode('login');
      setEmail(creds.email);
      setPassword(creds.password);
      setDemoNotice(
        `Filled ${demoRole === 'admin' ? 'Demo Admin' : 'Demo User'} credentials. Tap Continue to Sign In.`
      );
    } catch (err) {
      setErrorMsg(err instanceof ApiError ? err.message : 'Unable to prepare demo credentials.');
    } finally {
      setFillingDemo(null);
    }
  };

  const handlePrimarySubmit = async (e: FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    setEmailConflict(false);
    setDemoNotice(null);
    setSubmitting(true);

    try {
      if (mode === 'login') {
        await login(email.trim(), password.trim());
      } else {
        if (role === 'admin' && (!adminUnlocked || !adminGrantToken)) {
          setErrorMsg('Please unlock the Admin option with the admin passcode first.');
          setShowAdminPasscodePrompt(true);
          setSubmitting(false);
          return;
        }
        if (!policy.isAcceptable) {
          setErrorMsg('Please meet all password strength requirements before continuing.');
          setSubmitting(false);
          return;
        }
        if (password.trim() !== confirmPassword.trim()) {
          setErrorMsg('Passwords do not match.');
          setSubmitting(false);
          return;
        }
        await register(
          fullName.trim(),
          email.trim(),
          password.trim(),
          role,
          role === 'admin' ? adminGrantToken ?? undefined : undefined
        );
      }
    } catch (err) {
      if (err instanceof ApiError) {
        setErrorMsg(err.message);
        setEmailConflict(err.status === 409 || err.message.toLowerCase().includes('already exists'));
        if (err.lockedUntil) {
          setLockedUntil(err.lockedUntil);
        }
      } else {
        setErrorMsg('Unable to complete authentication request.');
      }
    } finally {
      setSubmitting(false);
    }
  };

  const handleSendEmailOtp = async () => {
    if (!mfaChallenge) return;
    setErrorMsg(null);
    setSendingEmailOtp(true);
    try {
      const res = await authApi.sendEmailOtp(mfaChallenge.mfaChallengeToken);
      const ttlMs = res.serverNow
        ? Math.max(1000, res.expiresAt - res.serverNow)
        : (res.ttlSeconds ?? 180) * 1000;
      setEmailSentTo(res.maskedEmail);
      setEmailOtpExpiresAt(Date.now() + ttlMs);
      setEmailDeliveryMessage(
        res.message ||
          `6-digit verification code sent to ${res.maskedEmail} (valid for 180 seconds).`
      );
      const inbox = await authApi.getSandboxInbox(mfaChallenge.mfaChallengeToken);
      setSandboxEmails(inbox.messages);
      setShowSimulatedInbox(true);
    } catch (err) {
      setErrorMsg(err instanceof ApiError ? err.message : 'Could not dispatch Email OTP.');
    } finally {
      setSendingEmailOtp(false);
    }
  };

  // Automatically dispatch Email OTP when user opens Email OTP tab if not yet sent
  useEffect(() => {
    if (
      mfaChallenge &&
      selectedMfaMethod === 'email_otp' &&
      !emailSentTo &&
      !sendingEmailOtp
    ) {
      void handleSendEmailOtp();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [mfaChallenge, selectedMfaMethod]);

  const handleMfaSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    const submittedCode = selectedMfaMethod === 'backup_code' ? backupCode : otpCode;

    if (!submittedCode.trim()) {
      setErrorMsg('Please enter your verification code.');
      return;
    }

    setSubmitting(true);
    try {
      await verifyMfa(selectedMfaMethod, submittedCode);
    } catch (err) {
      setErrorMsg(err instanceof ApiError ? err.message : 'Verification failed.');
    } finally {
      setSubmitting(false);
    }
  };

  const formatDuration = (seconds: number) => {
    const mins = Math.floor(seconds / 60);
    const secs = seconds % 60;
    return `${String(mins).padStart(2, '0')}:${String(secs).padStart(2, '0')}`;
  };

  const strengthColors = [
    'bg-slate-200 dark:bg-white/10',
    'bg-rose-500',
    'bg-amber-500',
    'bg-amber-400',
    'bg-sky-500',
    'bg-emerald-500',
  ];

  return (
    <div className="min-h-screen bg-white text-slate-900 dark:bg-[#090A0F] dark:text-slate-100">
      {/* Top Bar */}
      <header className="sticky top-0 z-30 border-b border-slate-200 bg-white/90 backdrop-blur-md pt-safe dark:border-white/10 dark:bg-[#090A0F]/90">
        <div className="mx-auto flex max-w-6xl items-center justify-between gap-4 px-4 py-3 sm:px-6">
          <a
            href="#authentication"
            className="font-display text-lg font-bold tracking-tight text-slate-900 dark:text-white whitespace-nowrap shrink-0"
          >
            SentinelAuth
          </a>

          <nav className="hidden lg:flex items-center gap-6 text-sm font-medium text-slate-600 dark:text-slate-300">
            <a
              href="#authentication"
              className="hover:text-slate-900 dark:hover:text-white transition-colors whitespace-nowrap shrink-0"
            >
              Sign In Portal
            </a>
            <a
              href="#architecture"
              className="hover:text-slate-900 dark:hover:text-white transition-colors whitespace-nowrap shrink-0"
            >
              Security Architecture
            </a>
            <a
              href="#factors"
              className="hover:text-slate-900 dark:hover:text-white transition-colors whitespace-nowrap shrink-0"
            >
              MFA Protocols
            </a>
          </nav>

          <div className="flex items-center gap-2 shrink-0">
            <ThemeSwitcher />
            <PWAInstallButton />
            <button
              type="button"
              onClick={() => switchMode(mode === 'login' ? 'register' : 'login')}
              className="min-h-[44px] rounded-xl bg-slate-900 px-4 py-2 text-xs font-semibold text-amber-400 transition-colors hover:bg-slate-800 dark:bg-blue-600 dark:text-white dark:hover:bg-blue-500 whitespace-nowrap shrink-0"
            >
              {mode === 'login' ? 'Create Account' : 'Sign In'}
            </button>
          </div>
        </div>
      </header>

      {/* Main Split Portal */}
      <main id="authentication" className="mx-auto max-w-6xl px-4 py-8 sm:px-6 lg:py-14">
        <div className="grid grid-cols-1 gap-10 lg:grid-cols-12 lg:items-start">
          {/* Left Column: Auth Card */}
          <section className="lg:col-span-6">
            <div className="rounded-2xl border border-slate-200 bg-[#F8FAFC] p-5 shadow-xs sm:p-8 dark:border-white/10 dark:bg-[#121520]">
              {!mfaChallenge ? (
                <>
                  {/* Mode Switcher */}
                  <div className="mb-6 flex items-center gap-1 rounded-xl border border-slate-200 bg-white p-1 dark:border-white/10 dark:bg-[#090A0F]">
                    <button
                      type="button"
                      onClick={() => switchMode('login')}
                      className={`min-h-[44px] flex-1 rounded-lg px-4 text-sm font-medium transition-colors whitespace-nowrap ${
                        mode === 'login'
                          ? 'bg-slate-900 text-amber-400 dark:bg-blue-600 dark:text-white'
                          : 'text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-white'
                      }`}
                    >
                      Sign In
                    </button>
                    <button
                      type="button"
                      onClick={() => switchMode('register')}
                      className={`min-h-[44px] flex-1 rounded-lg px-4 text-sm font-medium transition-colors whitespace-nowrap ${
                        mode === 'register'
                          ? 'bg-slate-900 text-amber-400 dark:bg-blue-600 dark:text-white'
                          : 'text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-white'
                      }`}
                    >
                      Sign Up
                    </button>
                  </div>

                  <div className="mb-5">
                    <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-white">
                      {mode === 'login'
                        ? 'Authenticate to SentinelAuth'
                        : 'Create a protected account'}
                    </h1>
                    <p className="mt-1.5 text-sm text-slate-600 dark:text-slate-300">
                      {mode === 'login'
                        ? 'Verify primary credentials, then complete multifactor verification when enrolled.'
                        : 'Generates salted password hashes and 8 emergency backup codes immediately.'}
                    </p>
                  </div>

                  {/* Quick One-Tap Demo Fill Buttons on Sign In */}
                  {mode === 'login' && (
                    <div className="mb-5 rounded-xl border border-amber-500/30 bg-amber-50/70 p-3.5 dark:border-pink-500/25 dark:bg-[#090A0F]/70">
                      <div className="mb-2 flex items-center justify-between text-xs">
                        <span className="font-semibold text-slate-900 dark:text-pink-400">
                          Presentation Quick Fill
                        </span>
                        <span className="text-slate-600 dark:text-slate-400">
                          One-tap demo access
                        </span>
                      </div>
                      <div className="grid grid-cols-2 gap-2">
                        <button
                          type="button"
                          disabled={fillingDemo !== null}
                          onClick={() => void handleFillDemo('admin')}
                          className="inline-flex min-h-[44px] items-center justify-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 text-xs font-semibold text-slate-900 hover:bg-slate-100 dark:border-blue-500/40 dark:bg-[#121520] dark:text-sky-300 dark:hover:bg-blue-600/20"
                        >
                          <UserCheck className="h-3.5 w-3.5 shrink-0" />
                          <span>{fillingDemo === 'admin' ? 'Preparing...' : 'Demo Admin'}</span>
                        </button>
                        <button
                          type="button"
                          disabled={fillingDemo !== null}
                          onClick={() => void handleFillDemo('member')}
                          className="inline-flex min-h-[44px] items-center justify-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 text-xs font-semibold text-slate-900 hover:bg-slate-100 dark:border-pink-500/40 dark:bg-[#121520] dark:text-pink-300 dark:hover:bg-pink-500/20"
                        >
                          <UserCheck className="h-3.5 w-3.5 shrink-0" />
                          <span>{fillingDemo === 'member' ? 'Preparing...' : 'Demo User'}</span>
                        </button>
                      </div>
                    </div>
                  )}

                  {demoNotice && (
                    <div
                      role="status"
                      className="mb-4 flex items-center gap-2.5 rounded-xl border border-amber-500/40 bg-amber-50 px-3.5 py-2.5 text-xs font-medium text-slate-900 dark:border-sky-400/30 dark:bg-sky-500/10 dark:text-sky-200"
                    >
                      <Check className="h-4 w-4 shrink-0 text-amber-600 dark:text-sky-400" />
                      <span>{demoNotice}</span>
                    </div>
                  )}

                  {signedOutAlert && (
                    <div
                      role="alert"
                      data-testid="signed-out-alert-banner"
                      className="mb-5 flex items-start justify-between gap-3 rounded-xl border-2 border-rose-500 bg-rose-50 px-4 py-3.5 text-sm font-semibold text-rose-900 shadow-xs dark:border-rose-400 dark:bg-rose-500/15 dark:text-rose-100"
                    >
                      <div className="flex items-start gap-2.5">
                        <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-600 dark:text-rose-300" />
                        <span>{signedOutAlert}</span>
                      </div>
                      <button
                        type="button"
                        onClick={dismissSignedOutAlert}
                        className="text-xs font-semibold underline opacity-80 hover:opacity-100"
                      >
                        Dismiss
                      </button>
                    </div>
                  )}

                  {errorMsg && (
                    <div
                      role="alert"
                      className="mb-5 flex items-start gap-3 rounded-xl border border-rose-300 bg-rose-50 px-4 py-3 text-sm text-rose-900 dark:border-rose-500/40 dark:bg-rose-500/10 dark:text-rose-200"
                    >
                      <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-600 dark:text-rose-400" />
                      <div className="flex-1">
                        <p>{errorMsg}</p>
                        {lockRemainingSec > 0 && (
                          <p className="mt-1 font-mono text-xs font-semibold text-rose-700 dark:text-rose-300 tabular-nums">
                            Lockout active · {formatDuration(lockRemainingSec)} remaining
                          </p>
                        )}
                        {emailConflict && mode === 'register' && (
                          <button
                            type="button"
                            onClick={() => {
                              switchMode('login');
                              setPassword('');
                              setConfirmPassword('');
                            }}
                            className="mt-2.5 inline-flex min-h-[36px] items-center rounded-lg bg-slate-900 px-3 text-xs font-semibold text-amber-400 hover:bg-slate-800 dark:bg-blue-600 dark:text-white dark:hover:bg-blue-500"
                          >
                            Switch to Sign In{email.trim() ? ` as ${email.trim()}` : ''}
                          </button>
                        )}
                      </div>
                    </div>
                  )}

                  <form onSubmit={handlePrimarySubmit} className="space-y-4">
                    {mode === 'register' && (
                      <>
                        <div>
                          <label
                            htmlFor="auth-full-name"
                            className="mb-1.5 block text-sm font-medium text-slate-800 dark:text-slate-200"
                          >
                            Full name
                          </label>
                          <input
                            id="auth-full-name"
                            type="text"
                            required
                            autoComplete="name"
                            value={fullName}
                            onChange={(e) => setFullName(e.target.value)}
                            placeholder="Alex Rivera"
                            className="h-12 w-full rounded-xl border border-slate-300 bg-white px-4 text-sm text-slate-900 placeholder:text-slate-400 focus:border-amber-500 focus:outline-none focus-visible:ring-2 focus-visible:ring-amber-500/25 dark:border-white/15 dark:bg-[#090A0F] dark:text-white dark:placeholder:text-slate-500 dark:focus:border-sky-400 dark:focus-visible:ring-sky-400/25"
                          />
                        </div>

                        <div>
                          <span className="mb-1.5 block text-sm font-medium text-slate-800 dark:text-slate-200">
                            Account role
                          </span>
                          <div className="grid grid-cols-2 gap-2">
                            <button
                              type="button"
                              onClick={() => {
                                setRole('member');
                                setShowAdminPasscodePrompt(false);
                                setAdminPasscodeError(null);
                              }}
                              className={`min-h-[48px] rounded-xl border text-sm font-medium transition-colors ${
                                role === 'member'
                                  ? 'border-amber-500 bg-slate-900 text-amber-400 dark:border-sky-400 dark:bg-blue-600 dark:text-white'
                                  : 'border-slate-300 bg-white text-slate-700 hover:bg-slate-50 dark:border-white/15 dark:bg-[#090A0F] dark:text-slate-300'
                              }`}
                            >
                              User
                            </button>
                            <button
                              type="button"
                              onClick={() => void handleAdminRoleClick()}
                              className={`inline-flex min-h-[48px] items-center justify-center gap-1.5 rounded-xl border px-3 text-sm font-medium transition-colors ${
                                role === 'admin'
                                  ? 'border-amber-500 bg-slate-900 text-amber-400 dark:border-pink-500 dark:bg-pink-600 dark:text-white'
                                  : adminUnlocked
                                    ? 'border-emerald-500 bg-emerald-50 text-emerald-900 hover:bg-emerald-100 dark:border-emerald-400/60 dark:bg-emerald-500/15 dark:text-emerald-200 dark:hover:bg-emerald-500/25'
                                    : 'border-slate-300 bg-slate-100 text-slate-600 hover:border-amber-500/60 hover:text-slate-900 dark:border-white/15 dark:bg-[#090A0F] dark:text-slate-400 dark:hover:border-pink-500/50 dark:hover:text-slate-200'
                              }`}
                            >
                              {adminUnlocked ? (
                                <Unlock className="h-3.5 w-3.5 shrink-0" />
                              ) : (
                                <Lock className="h-3.5 w-3.5 shrink-0" />
                              )}
                              <span>{adminUnlocked ? 'Admin (Enabled)' : 'Admin'}</span>
                            </button>
                          </div>

                          {adminUnlockNotice && (
                            <div
                              role="status"
                              className="mt-2.5 flex items-center gap-2 rounded-xl border border-emerald-300 bg-emerald-50 px-3.5 py-2.5 text-xs font-medium text-emerald-900 dark:border-emerald-500/40 dark:bg-emerald-500/10 dark:text-emerald-200"
                            >
                              <ShieldCheck className="h-4 w-4 shrink-0 text-emerald-600 dark:text-emerald-400" />
                              <span>{adminUnlockNotice}</span>
                            </div>
                          )}

                          {showAdminPasscodePrompt && !adminUnlocked && (
                            <div className="mt-3 space-y-3 rounded-xl border border-amber-500/40 bg-white p-4 dark:border-pink-500/40 dark:bg-[#090A0F]">
                              <div className="flex items-start justify-between gap-2">
                                <div>
                                  <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-900 dark:text-pink-300">
                                    <KeyRound className="h-3.5 w-3.5 shrink-0" />
                                    <span>
                                      {adminPasscodeConfigured === false
                                        ? 'Set First-Run Admin Passcode'
                                        : 'Enter Admin Passcode'}
                                    </span>
                                  </div>
                                  <p className="mt-1 text-xs text-slate-600 dark:text-slate-400">
                                    {adminPasscodeConfigured === false
                                      ? 'Choose any admin passcode (4+ characters) to protect and unlock Admin registration.'
                                      : 'Enter the admin passcode to enable the Admin role option.'}
                                  </p>
                                </div>
                              </div>

                              {adminPasscodeError && (
                                <div
                                  role="alert"
                                  className="flex items-center gap-2 rounded-lg border border-rose-300 bg-rose-50 px-3 py-2 text-xs text-rose-900 dark:border-rose-500/40 dark:bg-rose-500/10 dark:text-rose-200"
                                >
                                  <AlertCircle className="h-3.5 w-3.5 shrink-0 text-rose-600 dark:text-rose-400" />
                                  <span>{adminPasscodeError}</span>
                                </div>
                              )}

                              <div className="relative">
                                <input
                                  type={showAdminPasscode ? 'text' : 'password'}
                                  value={adminPasscodeInput}
                                  onChange={(e) => setAdminPasscodeInput(e.target.value)}
                                  onKeyDown={(e) => {
                                    if (e.key === 'Enter') {
                                      e.preventDefault();
                                      void handleVerifyAdminPasscode();
                                    }
                                  }}
                                  placeholder={
                                    adminPasscodeConfigured === false
                                      ? 'Create admin passcode (4+ chars)'
                                      : 'Enter admin passcode'
                                  }
                                  aria-label="Admin passcode"
                                  className="h-11 w-full rounded-xl border border-slate-300 bg-white pr-11 pl-3.5 text-sm text-slate-900 placeholder:text-slate-400 focus:border-amber-500 focus:outline-none dark:border-white/15 dark:bg-[#121520] dark:text-white dark:placeholder:text-slate-500 dark:focus:border-pink-400"
                                />
                                <button
                                  type="button"
                                  onClick={() => setShowAdminPasscode((prev) => !prev)}
                                  aria-label={
                                    showAdminPasscode ? 'Hide admin passcode' : 'Show admin passcode'
                                  }
                                  className="absolute inset-y-0 right-0 flex w-11 items-center justify-center text-slate-500 hover:text-slate-900 dark:text-slate-400 dark:hover:text-white"
                                >
                                  {showAdminPasscode ? (
                                    <EyeOff className="h-4 w-4" />
                                  ) : (
                                    <Eye className="h-4 w-4" />
                                  )}
                                </button>
                              </div>

                              {adminPasscodeConfigured === false && (
                                <input
                                  type={showAdminPasscode ? 'text' : 'password'}
                                  value={adminPasscodeConfirm}
                                  onChange={(e) => setAdminPasscodeConfirm(e.target.value)}
                                  onKeyDown={(e) => {
                                    if (e.key === 'Enter') {
                                      e.preventDefault();
                                      void handleVerifyAdminPasscode();
                                    }
                                  }}
                                  placeholder="Confirm admin passcode"
                                  aria-label="Confirm admin passcode"
                                  className="h-11 w-full rounded-xl border border-slate-300 bg-white px-3.5 text-sm text-slate-900 placeholder:text-slate-400 focus:border-amber-500 focus:outline-none dark:border-white/15 dark:bg-[#121520] dark:text-white dark:placeholder:text-slate-500 dark:focus:border-pink-400"
                                />
                              )}

                              <div className="flex items-center gap-2">
                                <button
                                  type="button"
                                  disabled={verifyingAdminPasscode || adminPasscodeConfigured === null}
                                  onClick={() => void handleVerifyAdminPasscode()}
                                  className="min-h-[40px] flex-1 rounded-xl bg-slate-900 px-3.5 text-xs font-semibold text-amber-400 transition-colors hover:bg-slate-800 disabled:opacity-50 dark:bg-pink-600 dark:text-white dark:hover:bg-pink-500"
                                >
                                  {verifyingAdminPasscode
                                    ? 'Verifying...'
                                    : adminPasscodeConfigured === false
                                      ? 'Save & Enable Admin'
                                      : 'Unlock Admin Option'}
                                </button>
                                <button
                                  type="button"
                                  onClick={() => {
                                    setShowAdminPasscodePrompt(false);
                                    setAdminPasscodeInput('');
                                    setAdminPasscodeConfirm('');
                                    setAdminPasscodeError(null);
                                  }}
                                  className="min-h-[40px] rounded-xl border border-slate-300 bg-white px-3.5 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-white/15 dark:bg-[#121520] dark:text-slate-300 dark:hover:bg-white/5"
                                >
                                  Cancel
                                </button>
                              </div>
                            </div>
                          )}
                        </div>
                      </>
                    )}

                    <div>
                      <label
                        htmlFor="auth-email"
                        className="mb-1.5 block text-sm font-medium text-slate-800 dark:text-slate-200"
                      >
                        Email address
                      </label>
                      <input
                        id="auth-email"
                        type="email"
                        required
                        autoComplete="email"
                        value={email}
                        onChange={(e) => {
                          setEmail(e.target.value);
                          if (lockedUntil) setLockedUntil(null);
                          if (errorMsg) setErrorMsg(null);
                          if (emailConflict) setEmailConflict(false);
                        }}
                        placeholder="alex.rivera@enterprise.io"
                        className="h-12 w-full rounded-xl border border-slate-300 bg-white px-4 text-sm text-slate-900 placeholder:text-slate-400 focus:border-amber-500 focus:outline-none focus-visible:ring-2 focus-visible:ring-amber-500/25 dark:border-white/15 dark:bg-[#090A0F] dark:text-white dark:placeholder:text-slate-500 dark:focus:border-sky-400 dark:focus-visible:ring-sky-400/25"
                      />
                    </div>

                    <div>
                      <label
                        htmlFor="auth-password"
                        className="mb-1.5 block text-sm font-medium text-slate-800 dark:text-slate-200"
                      >
                        Password
                      </label>
                      <div className="relative">
                        <input
                          id="auth-password"
                          type={showPassword ? 'text' : 'password'}
                          required
                          autoComplete={mode === 'login' ? 'current-password' : 'new-password'}
                          value={password}
                          onChange={(e) => setPassword(e.target.value)}
                          placeholder={
                            mode === 'login' ? 'Enter your password' : 'Minimum 8 characters'
                          }
                          className="h-12 w-full rounded-xl border border-slate-300 bg-white pr-12 pl-4 text-sm text-slate-900 placeholder:text-slate-400 focus:border-amber-500 focus:outline-none focus-visible:ring-2 focus-visible:ring-amber-500/25 dark:border-white/15 dark:bg-[#090A0F] dark:text-white dark:placeholder:text-slate-500 dark:focus:border-sky-400 dark:focus-visible:ring-sky-400/25"
                        />
                        <button
                          type="button"
                          onClick={() => setShowPassword((prev) => !prev)}
                          aria-label={showPassword ? 'Hide password' : 'Show password'}
                          className="absolute inset-y-0 right-0 flex w-12 items-center justify-center text-slate-500 hover:text-slate-900 dark:text-slate-400 dark:hover:text-white"
                        >
                          {showPassword ? (
                            <EyeOff className="h-4 w-4" />
                          ) : (
                            <Eye className="h-4 w-4" />
                          )}
                        </button>
                      </div>
                    </div>

                    {mode === 'register' && (
                      <>
                        <div className="rounded-xl border border-slate-200 bg-white p-4 dark:border-white/10 dark:bg-[#090A0F]">
                          <div className="mb-2 flex items-center justify-between text-xs">
                            <span className="font-medium text-slate-700 dark:text-slate-200">
                              Password strength meter
                            </span>
                            <span className="font-mono font-semibold text-slate-700 dark:text-sky-400 tabular-nums">
                              {policy.score}/5 checks
                            </span>
                          </div>
                          <div className="mb-3 grid grid-cols-5 gap-1.5">
                            {[1, 2, 3, 4, 5].map((step) => (
                              <div
                                key={step}
                                className={`h-1.5 rounded-full transition-colors ${
                                  policy.score >= step
                                    ? strengthColors[policy.score]
                                    : 'bg-slate-200 dark:bg-white/10'
                                }`}
                              />
                            ))}
                          </div>
                          <div className="grid grid-cols-1 gap-1.5 text-xs sm:grid-cols-2">
                            {[
                              { ok: policy.minLength, label: '8+ characters' },
                              { ok: policy.hasUppercase, label: 'Uppercase letter' },
                              { ok: policy.hasLowercase, label: 'Lowercase letter' },
                              { ok: policy.hasNumber, label: 'Numeric digit' },
                              { ok: policy.hasSymbol, label: 'Special symbol' },
                            ].map((rule) => (
                              <div
                                key={rule.label}
                                className={`flex items-center gap-1.5 ${
                                  rule.ok
                                    ? 'text-emerald-700 dark:text-emerald-400'
                                    : 'text-slate-500 dark:text-slate-400'
                                }`}
                              >
                                <Check
                                  className={`h-3.5 w-3.5 shrink-0 ${
                                    rule.ok
                                      ? 'text-emerald-600 dark:text-emerald-400'
                                      : 'text-slate-300 dark:text-slate-600'
                                  }`}
                                />
                                <span>{rule.label}</span>
                              </div>
                            ))}
                          </div>
                        </div>

                        <div>
                          <label
                            htmlFor="auth-confirm-password"
                            className="mb-1.5 block text-sm font-medium text-slate-800 dark:text-slate-200"
                          >
                            Confirm password
                          </label>
                          <input
                            id="auth-confirm-password"
                            type={showPassword ? 'text' : 'password'}
                            required
                            autoComplete="new-password"
                            value={confirmPassword}
                            onChange={(e) => setConfirmPassword(e.target.value)}
                            placeholder="Re-enter your password"
                            className="h-12 w-full rounded-xl border border-slate-300 bg-white px-4 text-sm text-slate-900 placeholder:text-slate-400 focus:border-amber-500 focus:outline-none focus-visible:ring-2 focus-visible:ring-amber-500/25 dark:border-white/15 dark:bg-[#090A0F] dark:text-white dark:placeholder:text-slate-500 dark:focus:border-sky-400 dark:focus-visible:ring-sky-400/25"
                          />
                        </div>
                      </>
                    )}

                    <button
                      type="submit"
                      disabled={submitting || lockRemainingSec > 0}
                      className="flex min-h-[48px] w-full items-center justify-center gap-2 rounded-xl bg-slate-900 px-5 text-sm font-semibold text-amber-400 transition-colors hover:bg-slate-800 disabled:cursor-not-allowed disabled:bg-slate-300 disabled:text-slate-500 dark:bg-blue-600 dark:text-white dark:hover:bg-blue-500 dark:disabled:bg-white/10 dark:disabled:text-slate-500"
                    >
                      <Lock className="h-4 w-4 shrink-0" />
                      <span>
                        {submitting
                          ? mode === 'login'
                            ? 'Verifying credentials...'
                            : 'Creating account...'
                          : mode === 'login'
                            ? 'Continue to Sign In'
                            : 'Create Protected Account'}
                      </span>
                    </button>
                  </form>
                </>
              ) : (
                /* Stage 2: Dedicated MFA Challenge */
                <div>
                  <button
                    type="button"
                    onClick={cancelMfaChallenge}
                    className="mb-4 inline-flex min-h-[44px] items-center gap-1.5 text-xs font-medium text-slate-600 hover:text-slate-900 dark:text-slate-300 dark:hover:text-white"
                  >
                    <ArrowLeft className="h-4 w-4" />
                    <span>Back to Sign In</span>
                  </button>

                  <div className="mb-5">
                    <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-white">
                      Second-factor verification
                    </h1>
                    <div className="mt-1.5 flex flex-wrap items-center gap-2 text-xs text-slate-600 dark:text-slate-400">
                      <span>{mfaChallenge.maskedEmail}</span>
                      <span aria-hidden="true">·</span>
                      <span className="font-mono tabular-nums">
                        Session challenge expires in {formatDuration(challengeRemainingSec)}
                      </span>
                    </div>
                  </div>

                  {/* MFA Method Selector Tabs */}
                  <div className="mb-6 flex items-center gap-1 rounded-xl border border-slate-200 bg-white p-1 dark:border-white/10 dark:bg-[#090A0F]">
                    {mfaChallenge.availableMethods.map((method) => (
                      <button
                        key={method}
                        type="button"
                        onClick={() => {
                          setSelectedMfaMethod(method);
                          setErrorMsg(null);
                        }}
                        className={`min-h-[44px] flex-1 rounded-lg px-2.5 text-xs font-semibold transition-colors whitespace-nowrap ${
                          selectedMfaMethod === method
                            ? 'bg-slate-900 text-amber-400 dark:bg-blue-600 dark:text-white'
                            : 'text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-white'
                        }`}
                      >
                        {METHOD_LABELS[method]}
                      </button>
                    ))}
                  </div>

                  {errorMsg && (
                    <div
                      role="alert"
                      className="mb-5 flex items-start gap-3 rounded-xl border border-rose-300 bg-rose-50 px-4 py-3 text-sm text-rose-900 dark:border-rose-500/40 dark:bg-rose-500/10 dark:text-rose-200"
                    >
                      <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-600 dark:text-rose-400" />
                      <span>{errorMsg}</span>
                    </div>
                  )}

                  <form onSubmit={handleMfaSubmit} className="space-y-5">
                    {selectedMfaMethod === 'totp' && (
                      <div className="space-y-4">
                        <div className="flex items-center justify-between gap-4">
                          <div>
                            <div className="flex items-center gap-2 text-sm font-semibold text-slate-900 dark:text-white">
                              <Smartphone className="h-4 w-4 text-amber-600 dark:text-sky-400" />
                              <span>Authenticator App (TOTP)</span>
                            </div>
                            <p className="mt-1 text-xs text-slate-600 dark:text-slate-300">
                              Enter the 6-digit code from Google Authenticator, Apple Passwords, or
                              Authy.
                            </p>
                          </div>
                          <TotpCountdownRing secondsLeft={totpSecondsLeft} />
                        </div>
                        <OtpDigitInput value={otpCode} onChange={setOtpCode} autoFocus />
                      </div>
                    )}

                    {selectedMfaMethod === 'email_otp' && (
                      <div className="space-y-4">
                        <div className="flex flex-wrap items-center justify-between gap-3">
                          <div>
                            <div className="flex items-center gap-2 text-sm font-semibold text-slate-900 dark:text-white">
                              <Mail className="h-4 w-4 text-amber-600 dark:text-sky-400" />
                              <span>Email One-Time Passcode</span>
                            </div>
                            <p className="mt-1 text-xs text-slate-600 dark:text-slate-300">
                              3-minute expiring code sent to {mfaChallenge.maskedEmail}.
                            </p>
                          </div>
                          <button
                            type="button"
                            onClick={() => void handleSendEmailOtp()}
                            disabled={sendingEmailOtp}
                            className="min-h-[44px] rounded-xl border border-slate-300 bg-white px-4 text-xs font-semibold text-slate-900 hover:bg-slate-100 dark:border-sky-400/40 dark:bg-[#090A0F] dark:text-sky-300 dark:hover:bg-sky-500/10 whitespace-nowrap"
                          >
                            {sendingEmailOtp
                              ? 'Dispatching...'
                              : emailSentTo
                                ? 'Resend Code'
                                : 'Send Code'}
                          </button>
                        </div>

                        {emailSentTo && (
                          <div className="rounded-xl border border-emerald-300 bg-emerald-50 px-3.5 py-2.5 text-xs text-emerald-900 dark:border-emerald-500/35 dark:bg-emerald-500/10 dark:text-emerald-200">
                            <div className="flex items-center justify-between gap-2 font-semibold">
                              <span>Code dispatched to {emailSentTo}</span>
                              <span className="font-mono tabular-nums">
                                Expires in {formatDuration(emailOtpRemainingSec)}
                              </span>
                            </div>
                            {emailDeliveryMessage && (
                              <p className="mt-1 text-[11px] opacity-90">{emailDeliveryMessage}</p>
                            )}
                          </div>
                        )}

                        <OtpDigitInput value={otpCode} onChange={setOtpCode} />

                        {sandboxEmails.length > 0 && (
                          <div className="rounded-xl border border-amber-500/35 bg-white p-4 dark:border-pink-500/30 dark:bg-[#090A0F]">
                            <div className="flex items-center justify-between gap-2">
                              <div className="flex items-center gap-2 text-xs font-semibold text-slate-900 dark:text-pink-400">
                                <Inbox className="h-4 w-4" />
                                <span>Simulated Inbox · Live OTP</span>
                              </div>
                              <button
                                type="button"
                                onClick={() => setShowSimulatedInbox((p) => !p)}
                                className="text-xs font-medium text-slate-600 underline dark:text-slate-300"
                              >
                                {showSimulatedInbox ? 'Hide' : 'Show'}
                              </button>
                            </div>

                            {showSimulatedInbox && (
                              <div className="mt-3 space-y-2 border-t border-slate-200 pt-3 dark:border-white/10">
                                {sandboxEmails.slice(0, 2).map((msg) => (
                                  <div
                                    key={msg.id}
                                    className="flex items-center justify-between gap-3 text-xs"
                                  >
                                    <div className="min-w-0">
                                      <p className="truncate font-medium text-slate-900 dark:text-white">
                                        {msg.subject}
                                      </p>
                                      <p className="truncate text-slate-500 dark:text-slate-400">
                                        To: {msg.toEmail}
                                      </p>
                                    </div>
                                    <button
                                      type="button"
                                      onClick={() => setOtpCode(msg.code)}
                                      className="min-h-[40px] rounded-lg bg-slate-900 px-3 font-mono text-sm font-semibold text-amber-400 hover:bg-slate-800 dark:bg-blue-600 dark:text-white dark:hover:bg-blue-500 tabular-nums shrink-0"
                                    >
                                      Fill {msg.code}
                                    </button>
                                  </div>
                                ))}
                              </div>
                            )}
                          </div>
                        )}
                      </div>
                    )}

                    {selectedMfaMethod === 'backup_code' && (
                      <div className="space-y-3">
                        <div className="flex items-center gap-2 text-sm font-semibold text-slate-900 dark:text-white">
                          <KeyRound className="h-4 w-4 text-amber-600 dark:text-pink-400" />
                          <span>Emergency Backup Code</span>
                        </div>
                        <p className="text-xs text-slate-600 dark:text-slate-300">
                          Enter an unused 8-character backup code. It will be invalidated
                          immediately upon verification.
                        </p>
                        <input
                          type="text"
                          value={backupCode}
                          onChange={(e) => setBackupCode(e.target.value.toUpperCase())}
                          placeholder="ABCD-EFGH"
                          className="h-12 w-full rounded-xl border border-slate-300 bg-white px-4 font-mono text-base tracking-wider text-slate-900 placeholder:text-slate-400 focus:border-amber-500 focus:outline-none dark:border-white/15 dark:bg-[#090A0F] dark:text-white dark:placeholder:text-slate-500 dark:focus:border-sky-400"
                        />
                      </div>
                    )}

                    <button
                      type="submit"
                      disabled={submitting || challengeRemainingSec === 0}
                      className="flex min-h-[48px] w-full items-center justify-center gap-2 rounded-xl bg-slate-900 px-5 text-sm font-semibold text-amber-400 transition-colors hover:bg-slate-800 disabled:cursor-not-allowed disabled:bg-slate-300 disabled:text-slate-500 dark:bg-blue-600 dark:text-white dark:hover:bg-blue-500 dark:disabled:bg-white/10"
                    >
                      <ShieldCheck className="h-4 w-4 shrink-0" />
                      <span>
                        {submitting ? 'Verifying factor...' : 'Verify & Open Security Console'}
                      </span>
                    </button>
                  </form>
                </div>
              )}
            </div>
          </section>

          {/* Right Column: Enterprise Architecture Overview */}
          <section id="architecture" className="lg:col-span-6 lg:pt-2">
            <h2 className="text-3xl font-semibold tracking-tight text-slate-900 dark:text-white [text-wrap:balance]">
              Enterprise multifactor security engineered for desktop and mobile
            </h2>
            <p className="mt-3 max-w-xl text-base leading-relaxed text-slate-600 dark:text-slate-300">
              SentinelAuth enforces layered cryptographic authentication across primary credentials,
              rotating authenticator tokens, time-boxed email passcodes, and revocable device
              sessions.
            </p>

            <div
              id="factors"
              className="mt-8 divide-y divide-slate-200 border-y border-slate-200 dark:divide-white/10 dark:border-white/10"
            >
              <div className="py-5">
                <div className="flex items-baseline justify-between gap-4">
                  <h3 className="text-base font-semibold text-slate-900 dark:text-white">
                    01. Salted scrypt Credential Hashing
                  </h3>
                  <span className="font-mono text-xs text-amber-700 dark:text-sky-400 tabular-nums">
                    N=16384 · r=8 · p=1
                  </span>
                </div>
                <p className="mt-1.5 text-sm leading-relaxed text-slate-600 dark:text-slate-400">
                  Every password is salted with 16 random bytes and compared via timing-safe digest
                  checks so plaintext credentials are never persisted.
                </p>
              </div>

              <div className="py-5">
                <div className="flex items-baseline justify-between gap-4">
                  <h3 className="text-base font-semibold text-slate-900 dark:text-white">
                    02. RFC 6238 TOTP & Replay Protection
                  </h3>
                  <span className="font-mono text-xs text-amber-700 dark:text-pink-400 tabular-nums">
                    30s step · ±1 drift
                  </span>
                </div>
                <p className="mt-1.5 text-sm leading-relaxed text-slate-600 dark:text-slate-400">
                  Scannable QR provisioning works with Google Authenticator, Apple Passwords, and
                  Authy while blocking reused codes within the same 30-second window.
                </p>
              </div>

              <div className="py-5">
                <div className="flex items-baseline justify-between gap-4">
                  <h3 className="text-base font-semibold text-slate-900 dark:text-white">
                    03. Email OTP & Single-Use Backup Codes
                  </h3>
                  <span className="font-mono text-xs text-amber-700 dark:text-sky-400 tabular-nums">
                    3m OTP · 8 codes
                  </span>
                </div>
                <p className="mt-1.5 text-sm leading-relaxed text-slate-600 dark:text-slate-400">
                  Registration issues 8 single-use emergency recovery codes automatically, paired
                  with 3-minute expiring Email OTP verification.
                </p>
              </div>

              <div className="py-5">
                <div className="flex items-baseline justify-between gap-4">
                  <h3 className="text-base font-semibold text-slate-900 dark:text-white">
                    04. Lockout Protection & Device Control
                  </h3>
                  <span className="font-mono text-xs text-amber-700 dark:text-pink-400 tabular-nums">
                    Configurable threshold
                  </span>
                </div>
                <p className="mt-1.5 text-sm leading-relaxed text-slate-600 dark:text-slate-400">
                  Repeated failed attempts automatically lock accounts, record blocked audit logs,
                  and empower admins to unlock users and revoke active device sessions.
                </p>
              </div>
            </div>
          </section>
        </div>
      </main>
    </div>
  );
}
