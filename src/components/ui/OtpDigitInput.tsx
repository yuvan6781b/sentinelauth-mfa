import { useRef, type ClipboardEvent, type KeyboardEvent } from 'react';

interface OtpDigitInputProps {
  value: string;
  onChange: (value: string) => void;
  disabled?: boolean;
  length?: number;
  autoFocus?: boolean;
}

export function OtpDigitInput({
  value,
  onChange,
  disabled = false,
  length = 6,
  autoFocus = false,
}: OtpDigitInputProps) {
  const inputsRef = useRef<Array<HTMLInputElement | null>>([]);
  const digits = Array.from({ length }, (_, idx) => value[idx] ?? '');

  const setDigitAt = (index: number, char: string) => {
    const clean = char.replace(/\D/g, '');
    const arr = Array.from({ length }, (_, i) => value[i] ?? '');
    arr[index] = clean.slice(-1);
    onChange(arr.join(''));
    if (clean && index < length - 1) {
      inputsRef.current[index + 1]?.focus();
    }
  };

  const handleKeyDown = (index: number, e: KeyboardEvent<HTMLInputElement>) => {
    if (e.key === 'Backspace') {
      e.preventDefault();
      const arr = Array.from({ length }, (_, i) => value[i] ?? '');
      if (arr[index]) {
        arr[index] = '';
        onChange(arr.join(''));
      } else if (index > 0) {
        arr[index - 1] = '';
        onChange(arr.join(''));
        inputsRef.current[index - 1]?.focus();
      }
    } else if (e.key === 'ArrowLeft' && index > 0) {
      e.preventDefault();
      inputsRef.current[index - 1]?.focus();
    } else if (e.key === 'ArrowRight' && index < length - 1) {
      e.preventDefault();
      inputsRef.current[index + 1]?.focus();
    }
  };

  const handlePaste = (e: ClipboardEvent<HTMLInputElement>) => {
    e.preventDefault();
    const pasted = e.clipboardData.getData('text').replace(/\D/g, '').slice(0, length);
    if (!pasted) return;
    onChange(pasted);
    const focusIdx = Math.min(pasted.length, length - 1);
    inputsRef.current[focusIdx]?.focus();
  };

  return (
    <div
      className="grid grid-cols-6 gap-2 sm:max-w-xs"
      role="group"
      aria-label="6-digit verification code"
    >
      {digits.map((digit, index) => (
        <input
          key={index}
          ref={(el) => {
            inputsRef.current[index] = el;
          }}
          type="text"
          inputMode="numeric"
          autoComplete="one-time-code"
          maxLength={1}
          autoFocus={autoFocus && index === 0}
          disabled={disabled}
          value={digit}
          onChange={(e) => setDigitAt(index, e.target.value)}
          onKeyDown={(e) => handleKeyDown(index, e)}
          onPaste={handlePaste}
          aria-label={`Digit ${index + 1}`}
          className="h-12 w-full min-w-[44px] rounded-xl border border-slate-300 bg-white text-center font-mono text-lg font-semibold text-slate-900 tabular-nums transition-colors focus:border-amber-500 focus:outline-none focus-visible:ring-2 focus-visible:ring-amber-500/25 disabled:bg-slate-100 disabled:text-slate-400 dark:border-white/15 dark:bg-[#0B0D14] dark:text-white dark:focus:border-sky-400 dark:focus-visible:ring-sky-400/25 dark:disabled:bg-white/5"
        />
      ))}
    </div>
  );
}
