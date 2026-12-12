interface TotpCountdownRingProps {
  secondsLeft: number;
  period?: number;
  size?: number;
}

export function TotpCountdownRing({
  secondsLeft,
  period = 30,
  size = 44,
}: TotpCountdownRingProps) {
  const strokeWidth = 3.5;
  const radius = (size - strokeWidth) / 2;
  const circumference = 2 * Math.PI * radius;
  const progress = Math.max(0, Math.min(1, secondsLeft / period));
  const dashOffset = circumference * (1 - progress);
  const urgent = secondsLeft <= 6;

  return (
    <div
      className="relative inline-flex items-center justify-center shrink-0"
      style={{ width: size, height: size }}
      aria-label={`${secondsLeft} seconds remaining`}
    >
      <svg width={size} height={size} className="-rotate-90">
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          fill="none"
          strokeWidth={strokeWidth}
          className="stroke-slate-200 dark:stroke-white/10"
        />
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          fill="none"
          strokeWidth={strokeWidth}
          strokeDasharray={circumference}
          strokeDashoffset={dashOffset}
          strokeLinecap="round"
          className={`transition-all duration-300 ${
            urgent
              ? 'stroke-rose-500 dark:stroke-pink-500'
              : 'stroke-amber-500 dark:stroke-sky-400'
          }`}
        />
      </svg>
      <span
        className={`absolute font-mono text-xs font-semibold tabular-nums ${
          urgent ? 'text-rose-600 dark:text-pink-400' : 'text-slate-900 dark:text-slate-100'
        }`}
      >
        {secondsLeft}s
      </span>
    </div>
  );
}
