import { useEffect, useRef, useState, type FormEvent } from 'react';
import {
  Award,
  Check,
  Flame,
  Gamepad2,
  Play,
  RotateCcw,
  Save,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Target,
  UserCog,
} from 'lucide-react';
import { useAuth } from '../../context/AuthContext';
import { ApiError, securityApi } from '../../services/api';

type TileKind = 'idle' | 'target' | 'bonus' | 'hazard';

interface BoardTile {
  kind: TileKind;
  expiresAt: number;
}

const GRID_SIZE = 12;
const ROUND_SECONDS = 20;

interface VaultHubViewProps {
  onOpenMfaTab: () => void;
}

export function VaultHubView({ onOpenMfaTab }: VaultHubViewProps) {
  const { token, user, updateUser } = useAuth();

  const vault = user?.vault ?? {
    displayName: user?.fullName ?? '',
    vaultTitle: user?.role === 'admin' ? 'Vault Commander' : 'Vault Member',
    bio: 'Protected by SentinelAuth multifactor authentication.',
    points: 100,
    highScore: 0,
    gamesPlayed: 0,
    lastPlayedAt: null,
  };

  // Protected profile editor state
  const [displayName, setDisplayName] = useState(vault.displayName);
  const [vaultTitle, setVaultTitle] = useState(vault.vaultTitle);
  const [bio, setBio] = useState(vault.bio);
  const [savingProfile, setSavingProfile] = useState(false);
  const [profileNotice, setProfileNotice] = useState<string | null>(null);
  const [profileError, setProfileError] = useState<string | null>(null);

  // Reflex Vault mini-game state
  const [gamePhase, setGamePhase] = useState<'ready' | 'playing' | 'finished'>('ready');
  const [timeLeft, setTimeLeft] = useState(ROUND_SECONDS);
  const [score, setScore] = useState(0);
  const [hits, setHits] = useState(0);
  const [combo, setCombo] = useState(1);
  const [tiles, setTiles] = useState<BoardTile[]>(() =>
    Array.from({ length: GRID_SIZE }, () => ({ kind: 'idle', expiresAt: 0 }))
  );
  const [savingScore, setSavingScore] = useState(false);
  const [scoreSavedMsg, setScoreSavedMsg] = useState<string | null>(null);

  const scoreRef = useRef(0);
  const hitsRef = useRef(0);
  const savedRoundRef = useRef(false);

  useEffect(() => {
    setDisplayName(vault.displayName);
    setVaultTitle(vault.vaultTitle);
    setBio(vault.bio);
  }, [vault.displayName, vault.vaultTitle, vault.bio]);

  const persistRoundScore = async (finalScore: number, finalHits: number) => {
    if (!token || savedRoundRef.current) return;
    savedRoundRef.current = true;
    setSavingScore(true);
    try {
      const res = await securityApi.saveVaultScore(token, {
        score: finalScore,
        hits: finalHits,
      });
      updateUser(res.user);
      setScoreSavedMsg(`Saved +${res.earnedPoints} points to your MFA-protected Vault!`);
    } catch (err) {
      setProfileError(err instanceof ApiError ? err.message : 'Could not save score.');
    } finally {
      setSavingScore(false);
    }
  };

  // Game countdown and node spawner
  useEffect(() => {
    if (gamePhase !== 'playing') return;

    const endAt = Date.now() + ROUND_SECONDS * 1000;

    const spawnTick = () => {
      const now = Date.now();
      const remaining = Math.max(0, Math.ceil((endAt - now) / 1000));
      setTimeLeft(remaining);

      if (remaining === 0) {
        setGamePhase('finished');
        setTiles(Array.from({ length: GRID_SIZE }, () => ({ kind: 'idle', expiresAt: 0 })));
        void persistRoundScore(scoreRef.current, hitsRef.current);
        return;
      }

      setTiles((prev) => {
        const next = prev.map((t) =>
          t.expiresAt > now ? t : { kind: 'idle' as TileKind, expiresAt: 0 }
        );
        const activeCount = next.filter((t) => t.kind === 'target' || t.kind === 'bonus').length;

        if (activeCount < 3) {
          const idleIndexes = next
            .map((t, idx) => (t.kind === 'idle' ? idx : -1))
            .filter((idx) => idx !== -1);

          if (idleIndexes.length > 0) {
            const pickIdx = idleIndexes[Math.floor(Math.random() * idleIndexes.length)];
            const roll = Math.random();
            const kind: TileKind = roll < 0.18 ? 'bonus' : roll < 0.3 ? 'hazard' : 'target';
            const lifetimeMs = kind === 'bonus' ? 1150 : 1450;
            next[pickIdx] = { kind, expiresAt: now + lifetimeMs };
          }
        }
        return next;
      });
    };

    spawnTick();
    const timer = window.setInterval(spawnTick, 350);
    return () => window.clearInterval(timer);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [gamePhase]);

  const startGame = () => {
    scoreRef.current = 0;
    hitsRef.current = 0;
    savedRoundRef.current = false;
    setScore(0);
    setHits(0);
    setCombo(1);
    setTimeLeft(ROUND_SECONDS);
    setScoreSavedMsg(null);
    setProfileError(null);
    setTiles(Array.from({ length: GRID_SIZE }, () => ({ kind: 'idle', expiresAt: 0 })));
    setGamePhase('playing');
  };

  const handleTilePress = (index: number) => {
    if (gamePhase !== 'playing') return;
    const tile = tiles[index];
    if (!tile || tile.kind === 'idle') {
      setCombo(1);
      return;
    }

    setTiles((prev) =>
      prev.map((t, idx) => (idx === index ? { kind: 'idle', expiresAt: 0 } : t))
    );

    if (tile.kind === 'hazard') {
      setCombo(1);
      const nextScore = Math.max(0, scoreRef.current - 10);
      scoreRef.current = nextScore;
      setScore(nextScore);
      return;
    }

    const base = tile.kind === 'bonus' ? 35 : 15;
    const gained = base * combo;
    const nextScore = scoreRef.current + gained;
    const nextHits = hitsRef.current + 1;
    scoreRef.current = nextScore;
    hitsRef.current = nextHits;
    setScore(nextScore);
    setHits(nextHits);
    setCombo((prev) => Math.min(4, prev + 1));
  };

  const handleSaveProfile = async (e: FormEvent) => {
    e.preventDefault();
    if (!token) return;
    setProfileNotice(null);
    setProfileError(null);
    setSavingProfile(true);
    try {
      const res = await securityApi.updateVaultProfile(token, {
        displayName,
        vaultTitle,
        bio,
      });
      updateUser(res.user);
      setProfileNotice('Protected Vault profile saved.');
    } catch (err) {
      setProfileError(err instanceof ApiError ? err.message : 'Unable to save Vault profile.');
    } finally {
      setSavingProfile(false);
    }
  };

  if (!user) return null;

  return (
    <div className="space-y-6">
      {/* Top Protected Vault KPI Row */}
      <div className="grid grid-cols-2 gap-3 sm:gap-4 lg:grid-cols-4">
        <div className="rounded-2xl border border-slate-200 bg-[#F8FAFC] p-4 sm:p-5 dark:border-white/10 dark:bg-[#121520]">
          <p className="text-xs font-medium text-slate-500 dark:text-slate-400">Vault Points</p>
          <p className="mt-2 font-mono text-2xl font-bold text-amber-600 dark:text-sky-400 tabular-nums">
            {vault.points.toLocaleString()}
          </p>
        </div>

        <div className="rounded-2xl border border-slate-200 bg-[#F8FAFC] p-4 sm:p-5 dark:border-white/10 dark:bg-[#121520]">
          <p className="text-xs font-medium text-slate-500 dark:text-slate-400">High Score</p>
          <p className="mt-2 font-mono text-2xl font-bold text-slate-900 dark:text-pink-400 tabular-nums">
            {vault.highScore.toLocaleString()}
          </p>
        </div>

        <div className="rounded-2xl border border-slate-200 bg-[#F8FAFC] p-4 sm:p-5 dark:border-white/10 dark:bg-[#121520]">
          <p className="text-xs font-medium text-slate-500 dark:text-slate-400">Rounds Played</p>
          <p className="mt-2 font-mono text-2xl font-bold text-slate-900 dark:text-white tabular-nums">
            {vault.gamesPlayed}
          </p>
        </div>

        <div className="rounded-2xl border border-slate-200 bg-[#F8FAFC] p-4 sm:p-5 dark:border-white/10 dark:bg-[#121520]">
          <p className="text-xs font-medium text-slate-500 dark:text-slate-400">Vault Lock</p>
          <div className="mt-2 flex items-center gap-2">
            {user.mfa.mfaConfigured ? (
              <span className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-100 px-2.5 py-1 text-xs font-semibold text-emerald-800 dark:bg-emerald-500/15 dark:text-emerald-300">
                <ShieldCheck className="h-4 w-4 shrink-0" />
                <span>MFA Protected</span>
              </span>
            ) : (
              <button
                type="button"
                onClick={onOpenMfaTab}
                className="inline-flex items-center gap-1.5 rounded-lg bg-amber-100 px-2.5 py-1 text-xs font-semibold text-amber-900 hover:bg-amber-200 dark:bg-pink-500/15 dark:text-pink-300 dark:hover:bg-pink-500/25"
              >
                <ShieldAlert className="h-4 w-4 shrink-0" />
                <span>Enable MFA (Step 1)</span>
              </button>
            )}
          </div>
        </div>
      </div>

      {/* Main Split: Reflex Arcade Game + Protected Profile Vault */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        {/* Interactive Mini Reflex / Arcade Game */}
        <section className="rounded-2xl border border-slate-200 bg-[#F8FAFC] p-5 sm:p-6 lg:col-span-7 dark:border-white/10 dark:bg-[#121520]">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2.5">
              <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-slate-900 text-amber-400 dark:bg-blue-600 dark:text-white">
                <Gamepad2 className="h-5 w-5" />
              </div>
              <div>
                <h2 className="text-base font-semibold text-slate-900 dark:text-white">
                  Cyber Reflex Vault · Mini Arcade
                </h2>
                <p className="text-xs text-slate-600 dark:text-slate-400">
                  Tap active security cores before they vanish. Avoid red lockouts!
                </p>
              </div>
            </div>

            <button
              type="button"
              onClick={startGame}
              className="inline-flex min-h-[44px] items-center gap-2 rounded-xl bg-slate-900 px-4 text-xs font-semibold text-amber-400 hover:bg-slate-800 dark:bg-blue-600 dark:text-white dark:hover:bg-blue-500 whitespace-nowrap"
            >
              {gamePhase === 'playing' ? (
                <>
                  <RotateCcw className="h-3.5 w-3.5" />
                  <span>Restart</span>
                </>
              ) : (
                <>
                  <Play className="h-3.5 w-3.5" />
                  <span>{gamePhase === 'finished' ? 'Play Again' : 'Start 20s Round'}</span>
                </>
              )}
            </button>
          </div>

          {/* Live Game Telemetry Bar */}
          <div className="mt-4 grid grid-cols-3 gap-2.5 rounded-xl border border-slate-200 bg-white p-3 dark:border-white/10 dark:bg-[#090A0F]">
            <div>
              <span className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
                Round Score
              </span>
              <p className="font-mono text-lg font-bold text-slate-900 dark:text-sky-400 tabular-nums">
                {score}
              </p>
            </div>
            <div>
              <span className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
                Combo Streak
              </span>
              <p className="flex items-center gap-1 font-mono text-lg font-bold text-amber-600 dark:text-pink-400 tabular-nums">
                <Flame className="h-4 w-4" />
                <span>x{combo}</span>
              </p>
            </div>
            <div>
              <span className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
                Time Left
              </span>
              <p className="font-mono text-lg font-bold text-slate-900 dark:text-white tabular-nums">
                {timeLeft}s
              </p>
            </div>
          </div>

          {scoreSavedMsg && (
            <div
              role="status"
              className="mt-4 flex items-center gap-2 rounded-xl border border-emerald-300 bg-emerald-50 px-3.5 py-2.5 text-xs font-semibold text-emerald-900 dark:border-emerald-500/40 dark:bg-emerald-500/10 dark:text-emerald-200"
            >
              <Award className="h-4 w-4 shrink-0 text-emerald-600 dark:text-emerald-400" />
              <span>{scoreSavedMsg}</span>
            </div>
          )}

          {/* 4x3 Reflex Target Grid */}
          <div className="mt-4 grid grid-cols-3 gap-2.5 sm:grid-cols-4 sm:gap-3">
            {tiles.map((tile, idx) => {
              const isTarget = tile.kind === 'target';
              const isBonus = tile.kind === 'bonus';
              const isHazard = tile.kind === 'hazard';

              return (
                <button
                  key={idx}
                  type="button"
                  disabled={gamePhase !== 'playing'}
                  onClick={() => handleTilePress(idx)}
                  aria-label={`Vault node ${idx + 1} ${tile.kind}`}
                  className={`flex min-h-[76px] flex-col items-center justify-center rounded-xl border text-xs font-bold transition-all active:scale-95 ${
                    isTarget
                      ? 'border-amber-500 bg-slate-900 text-amber-400 shadow-md dark:border-sky-400 dark:bg-blue-600 dark:text-white'
                      : isBonus
                        ? 'border-amber-400 bg-amber-400 text-slate-950 shadow-md dark:border-pink-400 dark:bg-pink-600 dark:text-white'
                        : isHazard
                          ? 'border-rose-500 bg-rose-600 text-white shadow-md'
                          : 'border-slate-200 bg-white text-slate-400 dark:border-white/10 dark:bg-[#090A0F] dark:text-slate-600'
                  }`}
                >
                  {isTarget && (
                    <>
                      <Target className="h-5 w-5" />
                      <span className="mt-1 font-mono text-[11px]">+{15 * combo}</span>
                    </>
                  )}
                  {isBonus && (
                    <>
                      <Sparkles className="h-5 w-5" />
                      <span className="mt-1 font-mono text-[11px]">+{35 * combo}</span>
                    </>
                  )}
                  {isHazard && (
                    <>
                      <ShieldAlert className="h-5 w-5" />
                      <span className="mt-1 font-mono text-[11px]">-10</span>
                    </>
                  )}
                  {tile.kind === 'idle' && <span className="font-mono text-[10px]">NODE {idx + 1}</span>}
                </button>
              );
            })}
          </div>

          <div className="mt-3 flex flex-wrap items-center justify-between gap-2 text-xs text-slate-500 dark:text-slate-400">
            <span>
              {gamePhase === 'ready'
                ? 'Press Start 20s Round to earn Vault Points.'
                : gamePhase === 'playing'
                  ? `Hits: ${hits} · Keep your combo alive!`
                  : savingScore
                    ? 'Saving round points to your protected Vault...'
                    : `Round complete · ${hits} hits · Final Score: ${score}`}
            </span>
            <span className="font-mono">Target +15 · Core +35 · Hazard -10</span>
          </div>
        </section>

        {/* Protected Profile Vault */}
        <section className="rounded-2xl border border-slate-200 bg-[#F8FAFC] p-5 sm:p-6 lg:col-span-5 dark:border-white/10 dark:bg-[#121520]">
          <div className="flex items-center gap-2.5">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-slate-200 bg-white text-amber-600 dark:border-white/10 dark:bg-[#090A0F] dark:text-pink-400">
              <UserCog className="h-5 w-5" />
            </div>
            <div>
              <h2 className="text-base font-semibold text-slate-900 dark:text-white">
                Protected Profile Vault
              </h2>
              <p className="text-xs text-slate-600 dark:text-slate-400">
                Only accessible after passing credential &amp; MFA verification.
              </p>
            </div>
          </div>

          {profileError && (
            <div
              role="alert"
              className="mt-4 rounded-xl border border-rose-300 bg-rose-50 px-3.5 py-2.5 text-xs text-rose-900 dark:border-rose-500/40 dark:bg-rose-500/10 dark:text-rose-200"
            >
              {profileError}
            </div>
          )}

          {profileNotice && (
            <div
              role="status"
              className="mt-4 flex items-center gap-2 rounded-xl border border-emerald-300 bg-emerald-50 px-3.5 py-2.5 text-xs font-medium text-emerald-900 dark:border-emerald-500/40 dark:bg-emerald-500/10 dark:text-emerald-200"
            >
              <Check className="h-4 w-4 shrink-0 text-emerald-600 dark:text-emerald-400" />
              <span>{profileNotice}</span>
            </div>
          )}

          <form onSubmit={handleSaveProfile} className="mt-5 space-y-4">
            <div>
              <label
                htmlFor="vault-display-name"
                className="mb-1.5 block text-xs font-semibold text-slate-700 dark:text-slate-300"
              >
                Display Name
              </label>
              <input
                id="vault-display-name"
                type="text"
                required
                minLength={2}
                maxLength={80}
                value={displayName}
                onChange={(e) => setDisplayName(e.target.value)}
                className="h-11 w-full rounded-xl border border-slate-300 bg-white px-3.5 text-sm text-slate-900 focus:border-amber-500 focus:outline-none dark:border-white/15 dark:bg-[#090A0F] dark:text-white dark:focus:border-sky-400"
              />
            </div>

            <div>
              <label
                htmlFor="vault-title"
                className="mb-1.5 block text-xs font-semibold text-slate-700 dark:text-slate-300"
              >
                Vault Codename / Title
              </label>
              <input
                id="vault-title"
                type="text"
                required
                maxLength={60}
                value={vaultTitle}
                onChange={(e) => setVaultTitle(e.target.value)}
                placeholder="Cyber Guardian"
                className="h-11 w-full rounded-xl border border-slate-300 bg-white px-3.5 text-sm text-slate-900 focus:border-amber-500 focus:outline-none dark:border-white/15 dark:bg-[#090A0F] dark:text-white dark:focus:border-sky-400"
              />
            </div>

            <div>
              <label
                htmlFor="vault-bio"
                className="mb-1.5 block text-xs font-semibold text-slate-700 dark:text-slate-300"
              >
                Protected Security Note / Bio
              </label>
              <textarea
                id="vault-bio"
                rows={3}
                maxLength={240}
                value={bio}
                onChange={(e) => setBio(e.target.value)}
                className="w-full rounded-xl border border-slate-300 bg-white p-3 text-sm text-slate-900 focus:border-amber-500 focus:outline-none dark:border-white/15 dark:bg-[#090A0F] dark:text-white dark:focus:border-sky-400"
              />
            </div>

            <button
              type="submit"
              disabled={savingProfile}
              className="inline-flex min-h-[46px] w-full items-center justify-center gap-2 rounded-xl bg-slate-900 px-4 text-xs font-semibold text-amber-400 hover:bg-slate-800 dark:bg-blue-600 dark:text-white dark:hover:bg-blue-500"
            >
              <Save className="h-4 w-4" />
              <span>{savingProfile ? 'Saving Profile...' : 'Save Protected Profile'}</span>
            </button>
          </form>
        </section>
      </div>
    </div>
  );
}
