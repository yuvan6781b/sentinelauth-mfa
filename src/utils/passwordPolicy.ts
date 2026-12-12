export interface PasswordPolicyChecklist {
  minLength: boolean;
  hasUppercase: boolean;
  hasLowercase: boolean;
  hasNumber: boolean;
  hasSymbol: boolean;
  score: number;
  isAcceptable: boolean;
}

export function checkPasswordPolicy(password: string): PasswordPolicyChecklist {
  const minLength = password.length >= 8;
  const hasUppercase = /[A-Z]/.test(password);
  const hasLowercase = /[a-z]/.test(password);
  const hasNumber = /\d/.test(password);
  const hasSymbol = /[^A-Za-z0-9]/.test(password);

  const score = [minLength, hasUppercase, hasLowercase, hasNumber, hasSymbol].filter(Boolean).length;

  return {
    minLength,
    hasUppercase,
    hasLowercase,
    hasNumber,
    hasSymbol,
    score,
    isAcceptable: score === 5,
  };
}
