import { createContext, useCallback, useContext, useState, type ReactNode } from 'react';
import { authApi } from '../services/api';
import type { MfaChallengeState, MfaMethod, SessionInfo, UserProfile, UserRole } from '../types/auth';

interface AuthContextValue {
  token: string | null;
  user: UserProfile | null;
  session: SessionInfo | null;
  mfaChallenge: MfaChallengeState | null;
  registrationBackupCodes: string[] | null;
  isAuthenticated: boolean;
  login: (email: string, password: string) => Promise<{ mfaRequired: boolean }>;
  register: (
    fullName: string,
    email: string,
    password: string,
    role: UserRole
  ) => Promise<void>;
  verifyMfa: (method: MfaMethod, code: string) => Promise<void>;
  cancelMfaChallenge: () => void;
  dismissRegistrationBackupCodes: () => void;
  refreshProfile: () => Promise<void>;
  updateUser: (user: UserProfile) => void;
  logout: () => Promise<void>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [token, setToken] = useState<string | null>(null);
  const [user, setUser] = useState<UserProfile | null>(null);
  const [session, setSession] = useState<SessionInfo | null>(null);
  const [mfaChallenge, setMfaChallenge] = useState<MfaChallengeState | null>(null);
  const [registrationBackupCodes, setRegistrationBackupCodes] = useState<string[] | null>(null);

  const login = useCallback(async (email: string, password: string) => {
    const res = await authApi.login({ email, password });
    if (res.mfaRequired) {
      setMfaChallenge({
        mfaChallengeToken: res.mfaChallengeToken,
        challengeExpiresAt: res.challengeExpiresAt,
        availableMethods: res.availableMethods,
        maskedEmail: res.maskedEmail,
      });
      return { mfaRequired: true };
    }

    setToken(res.token);
    setUser(res.user);
    setSession(res.session);
    setMfaChallenge(null);
    setRegistrationBackupCodes(null);
    return { mfaRequired: false };
  }, []);

  const register = useCallback(
    async (fullName: string, email: string, password: string, role: UserRole) => {
      const res = await authApi.register({ fullName, email, password, role });
      setToken(res.token);
      setUser(res.user);
      setSession(res.session);
      setMfaChallenge(null);
      setRegistrationBackupCodes(res.backupCodes ?? null);
    },
    []
  );

  const verifyMfa = useCallback(
    async (method: MfaMethod, code: string) => {
      if (!mfaChallenge) {
        throw new Error('No active MFA challenge.');
      }
      const res = await authApi.verifyMfa({
        mfaChallengeToken: mfaChallenge.mfaChallengeToken,
        method,
        code,
      });
      setToken(res.token);
      setUser(res.user);
      setSession(res.session);
      setMfaChallenge(null);
      setRegistrationBackupCodes(null);
    },
    [mfaChallenge]
  );

  const cancelMfaChallenge = useCallback(() => {
    setMfaChallenge(null);
  }, []);

  const dismissRegistrationBackupCodes = useCallback(() => {
    setRegistrationBackupCodes(null);
  }, []);

  const refreshProfile = useCallback(async () => {
    if (!token) return;
    try {
      const res = await authApi.getMe(token);
      setUser(res.user);
      setSession(res.session);
    } catch {
      setToken(null);
      setUser(null);
      setSession(null);
    }
  }, [token]);

  const updateUser = useCallback((nextUser: UserProfile) => {
    setUser(nextUser);
  }, []);

  const logout = useCallback(async () => {
    const activeToken = token;
    setToken(null);
    setUser(null);
    setSession(null);
    setMfaChallenge(null);
    setRegistrationBackupCodes(null);

    if (activeToken) {
      try {
        await authApi.logout(activeToken);
      } catch {
        // Session cleared in memory
      }
    }
  }, [token]);

  return (
    <AuthContext.Provider
      value={{
        token,
        user,
        session,
        mfaChallenge,
        registrationBackupCodes,
        isAuthenticated: Boolean(token && user),
        login,
        register,
        verifyMfa,
        cancelMfaChallenge,
        dismissRegistrationBackupCodes,
        refreshProfile,
        updateUser,
        logout,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error('useAuth must be used inside AuthProvider');
  }
  return ctx;
}
