import { useState } from 'react';
import { ArrowRight, CheckCircle2, ChevronDown, ChevronUp, ShieldCheck } from 'lucide-react';

export type GuidedTargetTab = 'vault' | 'mfa' | 'sessions' | 'audit' | 'password';

interface GuidedStepsCardProps {
  mfaConfigured: boolean;
  activeTab: GuidedTargetTab;
  onNavigateTab: (tab: GuidedTargetTab) => void;
}

export function GuidedStepsCard({
  mfaConfigured,
  activeTab,
  onNavigateTab,
}: GuidedStepsCardProps) {
  const [collapsed, setCollapsed] = useState(false);

  const steps: Array<{
    step: string;
    title: string;
    description: string;
    done: boolean;
    ctaLabel: string;
    targetTab: GuidedTargetTab;
  }> = [
    {
      step: 'Step 1',
      title: 'Enable TOTP or Email OTP',
      description: mfaConfigured
        ? 'MFA is active on your account. You can manage factors anytime.'
        : 'Protect your Vault Hub by enabling Authenticator (TOTP) or Email OTP.',
      done: mfaConfigured,
      ctaLabel: activeTab === 'mfa' ? 'Viewing MFA Setup' : 'Open MFA & Factors',
      targetTab: 'mfa',
    },
    {
      step: 'Step 2',
      title: 'Sign in from another device/browser',
      description:
        'Open SentinelAuth in a second browser tab, incognito window, or mobile device and sign in with this account.',
      done: false,
      ctaLabel: activeTab === 'sessions' ? 'Viewing Sessions' : 'View Active Sessions',
      targetTab: 'sessions',
    },
    {
      step: 'Step 3',
      title: 'Revoke a session & verify the alert',
      description:
        'Click Revoke Session on your other device. Within 3s it signs out with "You have been signed out by the user".',
      done: false,
      ctaLabel: 'Go to Session Control',
      targetTab: 'sessions',
    },
  ];

  return (
    <section
      aria-label="Guided MFA & Session Walkthrough"
      className="mb-6 rounded-2xl border border-amber-400/50 bg-[#F8FAFC] p-4 sm:p-5 dark:border-sky-400/30 dark:bg-[#121520]"
    >
      <div className="flex items-center justify-between gap-3">
        <div className="flex items-center gap-2.5">
          <ShieldCheck className="h-5 w-5 shrink-0 text-amber-600 dark:text-sky-400" />
          <div>
            <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
              Quick Guided Walkthrough · 3 Steps
            </h2>
            <p className="text-xs text-slate-600 dark:text-slate-400">
              Follow these steps to verify multifactor authentication and live session revocation.
            </p>
          </div>
        </div>

        <button
          type="button"
          onClick={() => setCollapsed((prev) => !prev)}
          className="inline-flex min-h-[36px] items-center gap-1 rounded-lg border border-slate-300 bg-white px-2.5 text-xs font-semibold text-slate-700 hover:bg-slate-100 dark:border-white/15 dark:bg-[#090A0F] dark:text-slate-300"
        >
          <span>{collapsed ? 'Show Steps' : 'Hide'}</span>
          {collapsed ? <ChevronDown className="h-3.5 w-3.5" /> : <ChevronUp className="h-3.5 w-3.5" />}
        </button>
      </div>

      {!collapsed && (
        <div className="mt-4 grid grid-cols-1 gap-3 md:grid-cols-3">
          {steps.map((item) => (
            <div
              key={item.step}
              className="flex flex-col justify-between rounded-xl border border-slate-200 bg-white p-3.5 dark:border-white/10 dark:bg-[#090A0F]"
            >
              <div>
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-xs font-bold uppercase tracking-wide text-amber-700 dark:text-sky-400">
                    {item.step}
                  </span>
                  {item.done && (
                    <span className="inline-flex items-center gap-1 rounded-md bg-emerald-100 px-2 py-0.5 text-[11px] font-semibold text-emerald-800 dark:bg-emerald-500/20 dark:text-emerald-300">
                      <CheckCircle2 className="h-3 w-3" />
                      <span>Done</span>
                    </span>
                  )}
                </div>
                <h3 className="mt-1.5 text-sm font-semibold text-slate-900 dark:text-white">
                  {item.title}
                </h3>
                <p className="mt-1 text-xs leading-relaxed text-slate-600 dark:text-slate-400">
                  {item.description}
                </p>
              </div>

              <button
                type="button"
                onClick={() => onNavigateTab(item.targetTab)}
                className="mt-3 inline-flex min-h-[36px] w-full items-center justify-center gap-1.5 rounded-lg border border-slate-300 bg-[#F8FAFC] px-3 text-xs font-semibold text-slate-900 hover:bg-slate-200/70 dark:border-white/15 dark:bg-[#121520] dark:text-sky-300 dark:hover:bg-white/10"
              >
                <span>{item.ctaLabel}</span>
                <ArrowRight className="h-3.5 w-3.5" />
              </button>
            </div>
          ))}
        </div>
      )}
    </section>
  );
}
