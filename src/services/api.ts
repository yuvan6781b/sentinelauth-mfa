import type {
  AdminUserSummary,
  AuditLogEntry,
  MfaChallengeState,
  MfaMethod,
  RuntimeSecuritySettings,
  SandboxEmail,
  SecurityPolicySpec,
  SessionInfo,
  TotpSetupData,
  UserProfile,
  UserRole,
  VaultProfile,
} from '../types/auth';

export class ApiError extends Error {
  status: number;
  lockedUntil?: number;
  revoked?: boolean;

  constructor(message: string, status: number, lockedUntil?: number, revoked?: boolean) {
    super(message);
    this.status = status;
    this.lockedUntil = lockedUntil;
    this.revoked = revoked;
  }
}

let unauthorizedHandler: ((message: string) => void) | null = null;

export function setUnauthorizedHandler(handler: ((message: string) => void) | null) {
  unauthorizedHandler = handler;
}

async function requestJson<T>(
  path: string,
  options: {
    method?: string;
    token?: string | null;
    headers?: Record<string, string>;
    body?: unknown;
  } = {}
): Promise<T> {
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    ...options.headers,
  };

  if (options.token) {
    headers.Authorization = `Bearer ${options.token}`;
  }

  const res = await fetch(path, {
    method: options.method ?? 'GET',
    headers,
    body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
  });

  const data = (await res.json().catch(() => ({}))) as {
    error?: string;
    lockedUntil?: number;
    revoked?: boolean;
  };

  if (!res.ok) {
    const errMsg = data.error || `Request failed with status ${res.status}`;
    if (res.status === 401 && options.token && unauthorizedHandler) {
      unauthorizedHandler(errMsg);
    }
    throw new ApiError(errMsg, res.status, data.lockedUntil, data.revoked);
  }

  return data as T;
}

export interface AuthSuccessPayload {
  token: string;
  user: UserProfile;
  session: SessionInfo;
  backupCodes?: string[];
}

export type LoginResponse =
  | ({ mfaRequired: false } & AuthSuccessPayload)
  | ({ mfaRequired: true } & MfaChallengeState);

export const authApi = {
  getDemoAccount(role: UserRole) {
    return requestJson<{ email: string; password: string; role: UserRole }>(
      '/api/auth/demo-account',
      {
        method: 'POST',
        body: { role },
      }
    );
  },

  getAdminPasscodeStatus() {
    return requestJson<{ configured: boolean }>('/api/auth/admin-passcode/status');
  },

  setupAdminPasscode(passcode: string) {
    return requestJson<{ verified: boolean; configured: boolean; adminGrantToken: string }>(
      '/api/auth/admin-passcode/setup',
      {
        method: 'POST',
        body: { passcode },
      }
    );
  },

  verifyAdminPasscode(passcode: string) {
    return requestJson<{ verified: boolean; adminGrantToken: string }>(
      '/api/auth/admin-passcode/verify',
      {
        method: 'POST',
        body: { passcode },
      }
    );
  },

  register(payload: {
    email: string;
    fullName: string;
    password: string;
    role: UserRole;
    adminGrantToken?: string;
  }) {
    return requestJson<AuthSuccessPayload>('/api/auth/register', {
      method: 'POST',
      body: payload,
    });
  },

  login(payload: { email: string; password: string }) {
    return requestJson<LoginResponse>('/api/auth/login', {
      method: 'POST',
      body: payload,
    });
  },

  sendEmailOtp(mfaChallengeToken: string) {
    return requestJson<{
      sent: boolean;
      maskedEmail: string;
      serverNow?: number;
      expiresAt: number;
      ttlSeconds?: number;
      deliveryMode?: 'smtp' | 'sandbox';
      message?: string;
    }>('/api/auth/mfa/email-otp/send', {
      method: 'POST',
      body: { mfaChallengeToken },
    });
  },

  getSandboxInbox(mfaChallengeToken: string) {
    return requestJson<{ messages: SandboxEmail[] }>('/api/auth/sandbox-inbox', {
      headers: { 'x-mfa-challenge': mfaChallengeToken },
    });
  },

  verifyMfa(payload: { mfaChallengeToken: string; method: MfaMethod; code: string }) {
    return requestJson<AuthSuccessPayload>('/api/auth/mfa/verify', {
      method: 'POST',
      body: payload,
    });
  },

  logout(token: string) {
    return requestJson<{ ok: boolean }>('/api/auth/logout', {
      method: 'POST',
      token,
    });
  },

  getMe(token: string) {
    return requestJson<{ user: UserProfile; session: SessionInfo }>('/api/auth/me', {
      token,
    });
  },
};

export const mfaApi = {
  setupTotp(token: string) {
    return requestJson<TotpSetupData>('/api/mfa/totp/setup', {
      method: 'POST',
      token,
    });
  },

  enableTotp(token: string, code: string) {
    return requestJson<{ user: UserProfile; backupCodes: string[] | null }>(
      '/api/mfa/totp/enable',
      {
        method: 'POST',
        token,
        body: { code },
      }
    );
  },

  disableTotp(token: string, payload: { password: string; code: string }) {
    return requestJson<{ user: UserProfile }>('/api/mfa/totp/disable', {
      method: 'POST',
      token,
      body: payload,
    });
  },

  toggleEmailMfa(token: string, payload: { password: string; enabled: boolean }) {
    return requestJson<{ user: UserProfile; backupCodes: string[] | null }>(
      '/api/mfa/email/toggle',
      {
        method: 'POST',
        token,
        body: payload,
      }
    );
  },

  regenerateBackupCodes(token: string, password: string) {
    return requestJson<{ user: UserProfile; backupCodes: string[] }>(
      '/api/mfa/backup-codes/regenerate',
      {
        method: 'POST',
        token,
        body: { password },
      }
    );
  },
};

export const securityApi = {
  getSessions(token: string) {
    return requestJson<{ sessions: SessionInfo[] }>('/api/security/sessions', { token });
  },

  simulateSession(token: string, presetIndex?: number) {
    return requestJson<{ session: SessionInfo }>('/api/security/sessions/simulate', {
      method: 'POST',
      token,
      body: { presetIndex },
    });
  },

  revokeSession(token: string, sessionId: string) {
    return requestJson<{ ok: boolean }>(`/api/security/sessions/${encodeURIComponent(sessionId)}`, {
      method: 'DELETE',
      token,
    });
  },

  revokeOtherSessions(token: string) {
    return requestJson<{ revokedCount: number }>('/api/security/sessions/revoke-others', {
      method: 'POST',
      token,
    });
  },

  getAuditLogs(token: string) {
    return requestJson<{ logs: AuditLogEntry[] }>('/api/security/audit-logs', { token });
  },

  changePassword(
    token: string,
    payload: { currentPassword: string; newPassword: string; revokeOthers: boolean }
  ) {
    return requestJson<{ ok: boolean }>('/api/security/password', {
      method: 'POST',
      token,
      body: payload,
    });
  },

  getPolicy(token: string) {
    return requestJson<{ policy: SecurityPolicySpec; settings: RuntimeSecuritySettings }>(
      '/api/security/policy',
      { token }
    );
  },

  updateSettings(token: string, payload: RuntimeSecuritySettings) {
    return requestJson<{ settings: RuntimeSecuritySettings }>('/api/security/settings', {
      method: 'POST',
      token,
      body: payload,
    });
  },

  getAdminUsers(token: string) {
    return requestJson<{ users: AdminUserSummary[] }>('/api/security/admin/users', { token });
  },

  unlockUser(token: string, userId: string) {
    return requestJson<{ ok: boolean }>(
      `/api/security/admin/unlock/${encodeURIComponent(userId)}`,
      {
        method: 'POST',
        token,
      }
    );
  },

  getVault(token: string) {
    return requestJson<{ vault: VaultProfile; user: UserProfile }>('/api/security/vault', {
      token,
    });
  },

  updateVaultProfile(
    token: string,
    payload: { displayName: string; vaultTitle: string; bio: string }
  ) {
    return requestJson<{ user: UserProfile; vault: VaultProfile }>('/api/security/vault/profile', {
      method: 'POST',
      token,
      body: payload,
    });
  },

  saveVaultScore(token: string, payload: { score: number; hits: number }) {
    return requestJson<{ user: UserProfile; vault: VaultProfile; earnedPoints: number }>(
      '/api/security/vault/score',
      {
        method: 'POST',
        token,
        body: payload,
      }
    );
  },
};
