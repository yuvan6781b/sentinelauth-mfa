import { Moon, Sun } from 'lucide-react';
import { useTheme } from '../../context/ThemeContext';

export function ThemeSwitcher() {
  const { theme, toggleTheme } = useTheme();
  const isCyber = theme === 'cyber';

  return (
    <button
      type="button"
      onClick={toggleTheme}
      aria-label={isCyber ? 'Switch to Royal Gold Executive theme' : 'Switch to Cyber Midnight theme'}
      className="inline-flex min-h-[44px] items-center gap-2 rounded-xl border border-slate-300 bg-white px-3 py-2 text-xs font-medium text-slate-900 transition-colors hover:bg-slate-100 dark:border-white/15 dark:bg-[#121520] dark:text-slate-100 dark:hover:bg-white/10 whitespace-nowrap shrink-0"
    >
      {isCyber ? (
        <>
          <Sun className="h-4 w-4 text-amber-400 shrink-0" />
          <span className="hidden sm:inline">Royal Gold</span>
        </>
      ) : (
        <>
          <Moon className="h-4 w-4 text-slate-900 shrink-0" />
          <span className="hidden sm:inline">Cyber Midnight</span>
        </>
      )}
    </button>
  );
}
