import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useRef,
  useState,
  type ReactNode,
} from 'react';
import { ApiError, authApi, setUnauthorizedHandler } from '../services/api';
import type { MfaChallengeState, MfaMethod, SessionInfo, UserProfile, UserRole } from '../types/auth';

const REVOKED_MESSAGE = 'You have been signed out by the user';

interface AuthContextValue {
  token: string | null;
  user: UserProfile | null;
  session: SessionInfo | null;
  mfaChallenge: MfaChallengeState | null;
  registrationBackupCodes: string[] | null;
  signedOutAlert: string | null;
  isAuthenticated: boolean;
  login: (email: string, password: string) => Promise<{ mfaRequired: boolean }>;
  register: (
    fullName: string,
    email: string,
    password: string,
    role: UserRole,
    adminGrantToken?: string
  ) => Promise<void>;
  verifyMfa: (method: MfaMethod, code: string) => Promise<void>;
  cancelMfaChallenge: () => void;
  dismissRegistrationBackupCodes: () => void;
  dismissSignedOutAlert: () => void;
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
  const [signedOutAlert, setSignedOutAlert] = useState<string | null>(null);

  const revocationHandledRef = useRef(false);

  const handleSessionRevoked = useCallback((serverMessage?: string) => {
    if (revocationHandledRef.current) return;
    revocationHandledRef.current = true;

    const finalMessage =
      serverMessage && serverMessage.includes('signed out by the user')
        ? REVOKED_MESSAGE
        : serverMessage || REVOKED_MESSAGE;

    setToken(null);
    setUser(null);
    setSession(null);
    setMfaChallenge(null);
    setRegistrationBackupCodes(null);
    setSignedOutAlert(finalMessage);

    window.setTimeout(() => {
      try {
        window.alert(REVOKED_MESSAGE);
      } catch {
        // Ignore if browser/iframe suppresses native alert dialogs
      }
    }, 50);
  }, []);

  // Wire global 401 interceptor when authenticated
  useEffect(() => {
    if (!token || !user) {
      setUnauthorizedHandler(null);
      return;
    }

    revocationHandledRef.current = false;
    setUnauthorizedHandler((message) => {
      handleSessionRevoked(message);
    });

    return () => {
      setUnauthorizedHandler(null);
    };
  }, [token, user, handleSessionRevoked]);

  // Poll active session status every 3 seconds while authenticated
  useEffect(() => {
    if (!token || !user) return;

    let cancelled = false;
    const pollSession = async () => {
      try {
        const res = await authApi.getMe(token);
        if (!cancelled) {
          setUser(res.user);
          setSession(res.session);
        }
      } catch (err) {
        if (!cancelled && err instanceof ApiError && err.status === 401) {
          handleSessionRevoked(err.message);
        }
      }
    };

    const intervalId = window.setInterval(() => {
      void pollSession();
    }, 3000);

    return () => {
      cancelled = true;
      window.clearInterval(intervalId);
    };
  }, [token, user, handleSessionRevoked]);

  const login = useCallback(async (email: string, password: string) => {
    setSignedOutAlert(null);
    revocationHandledRef.current = false;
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
    async (
      fullName: string,
      email: string,
      password: string,
      role: UserRole,
      adminGrantToken?: string
    ) => {
      setSignedOutAlert(null);
      revocationHandledRef.current = false;
      const res = await authApi.register({ fullName, email, password, role, adminGrantToken });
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
      setSignedOutAlert(null);
      revocationHandledRef.current = false;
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

  const dismissSignedOutAlert = useCallback(() => {
    setSignedOutAlert(null);
  }, []);

  const refreshProfile = useCallback(async () => {
    if (!token) return;
    try {
      const res = await authApi.getMe(token);
      setUser(res.user);
      setSession(res.session);
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        handleSessionRevoked(err.message);
      } else {
        setToken(null);
        setUser(null);
        setSession(null);
      }
    }
  }, [token, handleSessionRevoked]);

  const updateUser = useCallback((nextUser: UserProfile) => {
    setUser(nextUser);
  }, []);

  const logout = useCallback(async () => {
    const activeToken = token;
    setUnauthorizedHandler(null);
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
        signedOutAlert,
        isAuthenticated: Boolean(token && user),
        login,
        register,
        verifyMfa,
        cancelMfaChallenge,
        dismissRegistrationBackupCodes,
        dismissSignedOutAlert,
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
