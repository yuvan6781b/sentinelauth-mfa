import { useState } from 'react';
import {
  Copy,
  Download,
  FileText,
  Gamepad2,
  KeyRound,
  Laptop,
  LogOut,
  ShieldCheck,
} from 'lucide-react';
import { useAuth } from '../../context/AuthContext';
import { PWAInstallButton } from '../ui/PWAInstallButton';
import { ThemeSwitcher } from '../ui/ThemeSwitcher';
import { AuditLogsView } from './AuditLogsView';
import { GuidedStepsCard } from './GuidedStepsCard';
import { MfaSettingsView } from './MfaSettingsView';
import { PasswordAndPolicyView } from './PasswordAndPolicyView';
import { SessionsView } from './SessionsView';
import { VaultHubView } from './VaultHubView';

type ConsoleTab = 'vault' | 'mfa' | 'sessions' | 'audit' | 'password';

const NAV_ITEMS: Array<{ id: ConsoleTab; label: string; shortLabel: string; icon: typeof ShieldCheck }> = [
  { id: 'vault', label: 'Game & Vault Hub', shortLabel: 'Vault', icon: Gamepad2 },
  { id: 'mfa', label: 'MFA & Factors', shortLabel: 'MFA', icon: ShieldCheck },
  { id: 'sessions', label: 'Active Sessions', shortLabel: 'Sessions', icon: Laptop },
  { id: 'audit', label: 'Audit Trail', shortLabel: 'Audit', icon: FileText },
  { id: 'password', label: 'Policy & Admin', shortLabel: 'Policy', icon: KeyRound },
];

export function SecurityConsole() {
  const { user, logout, registrationBackupCodes, dismissRegistrationBackupCodes } = useAuth();
  const [activeTab, setActiveTab] = useState<ConsoleTab>('vault');
  const [copiedRegCodes, setCopiedRegCodes] = useState(false);

  if (!user) return null;

  const activeLabel = NAV_ITEMS.find((n) => n.id === activeTab)?.label ?? 'Game & Vault Hub';

  const copyRegCodes = async (codes: string[]) => {
    await navigator.clipboard.writeText(codes.join('\n'));
    setCopiedRegCodes(true);
    window.setTimeout(() => setCopiedRegCodes(false), 2000);
  };

  const downloadRegCodes = (codes: string[]) => {
    const content = [
      'SentinelAuth Registration Emergency Backup Codes',
      `Account: ${user.email}`,
      `Generated: ${new Date().toISOString()}`,
      '',
      ...codes.map((c, idx) => `${idx + 1}. ${c}`),
    ].join('\n');

    const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = 'sentinel-auth-backup-codes.txt';
    link.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="flex min-h-screen bg-white text-slate-900 dark:bg-[#090A0F] dark:text-slate-100">
      {/* Tablet / Desktop Left Sidebar */}
      <aside className="hidden w-64 shrink-0 flex-col border-r border-slate-200 bg-[#F8FAFC] md:flex dark:border-white/10 dark:bg-[#121520]">
        <div className="border-b border-slate-200 px-6 py-4 dark:border-white/10">
          <span className="font-display text-lg font-bold tracking-tight text-slate-900 dark:text-white whitespace-nowrap">
            SentinelAuth
          </span>
        </div>

        <nav className="flex-1 space-y-1.5 p-4" aria-label="Security Console Navigation">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = activeTab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setActiveTab(item.id)}
                className={`flex min-h-[48px] w-full items-center gap-3 rounded-xl px-3.5 text-sm font-medium transition-colors whitespace-nowrap ${
                  active
                    ? 'bg-slate-900 text-amber-400 dark:bg-blue-600 dark:text-white'
                    : 'text-slate-700 hover:bg-slate-200/60 hover:text-slate-900 dark:text-slate-300 dark:hover:bg-white/5 dark:hover:text-white'
                }`}
              >
                <Icon className="h-4 w-4 shrink-0" />
                <span>{item.label}</span>
              </button>
            );
          })}
        </nav>

        <div className="border-t border-slate-200 p-4 text-xs dark:border-white/10">
          <p className="truncate font-semibold text-slate-900 dark:text-white">{user.fullName}</p>
          <p className="truncate text-slate-500 dark:text-slate-400">{user.email}</p>
        </div>
      </aside>

      {/* Main Content Area */}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-30 border-b border-slate-200 bg-white/90 backdrop-blur-md pt-safe dark:border-white/10 dark:bg-[#090A0F]/90">
          <div className="flex items-center justify-between gap-3 px-4 py-2.5 sm:px-6">
            <div className="flex items-center gap-2 text-sm text-slate-500 dark:text-slate-400 min-w-0">
              <span className="font-display font-bold text-slate-900 dark:text-white md:hidden whitespace-nowrap">
                SentinelAuth
              </span>
              <span className="hidden md:inline whitespace-nowrap">Security Console</span>
              <span aria-hidden="true">/</span>
              <span className="font-semibold text-slate-900 dark:text-white truncate">
                {activeLabel}
              </span>
            </div>

            <div className="flex items-center gap-2 shrink-0">
              <ThemeSwitcher />
              <PWAInstallButton />
              <button
                type="button"
                onClick={() => void logout()}
                aria-label="Sign Out"
                className="inline-flex min-h-[44px] items-center gap-1.5 rounded-xl border border-slate-300 bg-white px-3 text-xs font-semibold text-slate-900 hover:bg-slate-100 dark:border-white/15 dark:bg-[#121520] dark:text-slate-100 dark:hover:bg-white/10 whitespace-nowrap shrink-0"
              >
                <LogOut className="h-3.5 w-3.5 shrink-0" />
                <span className="hidden sm:inline">Sign Out</span>
              </button>
            </div>
          </div>
        </header>

        <main className="mx-auto w-full max-w-5xl flex-1 p-4 pb-24 sm:p-6 md:pb-10 lg:p-8">
          <GuidedStepsCard
            mfaConfigured={user.mfa.mfaConfigured}
            activeTab={activeTab}
            onNavigateTab={setActiveTab}
          />
          {activeTab === 'vault' && <VaultHubView onOpenMfaTab={() => setActiveTab('mfa')} />}
          {activeTab === 'mfa' && <MfaSettingsView />}
          {activeTab === 'sessions' && <SessionsView />}
          {activeTab === 'audit' && <AuditLogsView />}
          {activeTab === 'password' && <PasswordAndPolicyView />}
        </main>
      </div>

      {/* Mobile Sticky Bottom Navigation Bar (< 768px) */}
      <nav
        aria-label="Mobile Bottom Navigation"
        className="fixed bottom-0 left-0 right-0 z-40 border-t border-slate-200 bg-white/95 backdrop-blur-md pb-safe md:hidden dark:border-white/10 dark:bg-[#090A0F]/95"
      >
        <div className="grid grid-cols-5 items-center">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = activeTab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setActiveTab(item.id)}
                className={`flex min-h-[54px] flex-col items-center justify-center gap-1 px-1 py-1.5 transition-colors ${
                  active
                    ? 'text-amber-600 dark:text-sky-400'
                    : 'text-slate-500 hover:text-slate-900 dark:text-slate-400 dark:hover:text-white'
                }`}
              >
                <Icon className="h-5 w-5 shrink-0" />
                <span className="text-[11px] font-semibold tracking-tight leading-none whitespace-nowrap">
                  {item.shortLabel}
                </span>
              </button>
            );
          })}
        </div>
      </nav>

      {/* Post-Registration Emergency Backup Codes Modal */}
      {registrationBackupCodes && (
        <div className="fixed inset-0 z-50 flex items-end justify-center bg-black/65 p-4 backdrop-blur-xs sm:items-center">
          <div className="w-full max-w-lg rounded-2xl border border-amber-400 bg-white p-6 shadow-2xl dark:border-pink-500/40 dark:bg-[#121520]">
            <h2 className="text-lg font-semibold text-slate-900 dark:text-white">
              Emergency Recovery Backup Codes Generated
            </h2>
            <p className="mt-1.5 text-sm text-slate-600 dark:text-slate-300">
              Store these 8 single-use codes offline. Each code grants emergency access if your MFA
              device is unavailable.
            </p>

            <div className="mt-4 grid grid-cols-2 gap-2.5 sm:grid-cols-4">
              {registrationBackupCodes.map((code) => (
                <div
                  key={code}
                  className="rounded-xl border border-slate-200 bg-[#F8FAFC] px-2.5 py-2.5 text-center font-mono text-sm font-semibold tracking-wider text-slate-900 dark:border-white/15 dark:bg-[#090A0F] dark:text-pink-300 tabular-nums"
                >
                  {code}
                </div>
              ))}
            </div>

            <div className="mt-5 flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => void copyRegCodes(registrationBackupCodes)}
                  className="inline-flex min-h-[44px] items-center gap-1.5 rounded-xl border border-slate-300 bg-white px-3.5 text-xs font-semibold text-slate-900 hover:bg-slate-100 dark:border-white/15 dark:bg-[#090A0F] dark:text-white"
                >
                  <Copy className="h-3.5 w-3.5" />
                  <span>{copiedRegCodes ? 'Copied' : 'Copy All'}</span>
                </button>
                <button
                  type="button"
                  onClick={() => downloadRegCodes(registrationBackupCodes)}
                  className="inline-flex min-h-[44px] items-center gap-1.5 rounded-xl border border-slate-300 bg-white px-3.5 text-xs font-semibold text-slate-900 hover:bg-slate-100 dark:border-white/15 dark:bg-[#090A0F] dark:text-white"
                >
                  <Download className="h-3.5 w-3.5" />
                  <span>Download</span>
                </button>
              </div>

              <button
                type="button"
                onClick={dismissRegistrationBackupCodes}
                className="min-h-[48px] flex-1 rounded-xl bg-slate-900 px-5 text-xs font-semibold text-amber-400 hover:bg-slate-800 sm:flex-initial dark:bg-blue-600 dark:text-white dark:hover:bg-blue-500"
              >
                Continue to Console
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
