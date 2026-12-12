package com.sentinelauth.handler;

import com.google.gson.JsonObject;
import com.sentinelauth.config.AppConfig;
import com.sentinelauth.dao.AppSettingsDao;
import com.sentinelauth.dao.AuditLogDao;
import com.sentinelauth.dao.BackupCodeDao;
import com.sentinelauth.dao.OtpChallengeDao;
import com.sentinelauth.dao.SessionDao;
import com.sentinelauth.dao.UserDao;
import com.sentinelauth.http.AuthMiddleware;
import com.sentinelauth.http.HttpUtil;
import com.sentinelauth.model.BackupCode;
import com.sentinelauth.model.OtpChallenge;
import com.sentinelauth.model.User;
import com.sentinelauth.security.PasswordUtil;
import com.sentinelauth.security.TokenUtil;
import com.sentinelauth.security.TotpUtil;
import com.sentinelauth.service.EmailService;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;

import java.io.IOException;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Pattern;

public class AuthHandler implements HttpHandler {
    private static final Pattern EMAIL_PATTERN = Pattern.compile("^[^\\s@]+@[^\\s@]+\\.[^\\s@]{2,}$");

    private final AppConfig config;
    private final UserDao userDao;
    private final SessionDao sessionDao;
    private final OtpChallengeDao otpDao;
    private final BackupCodeDao backupCodeDao;
    private final AuditLogDao auditLogDao;
    private final AppSettingsDao appSettingsDao;
    private final EmailService emailService;
    private final AuthMiddleware authMiddleware;
    private final byte[] adminGrantKey = TokenUtil.generateRandomKey();

    public AuthHandler(AppConfig config, UserDao userDao, SessionDao sessionDao,
                       OtpChallengeDao otpDao, BackupCodeDao backupCodeDao,
                       AuditLogDao auditLogDao, AppSettingsDao appSettingsDao,
                       EmailService emailService, AuthMiddleware authMiddleware) {
        this.config = config;
        this.userDao = userDao;
        this.sessionDao = sessionDao;
        this.otpDao = otpDao;
        this.backupCodeDao = backupCodeDao;
        this.auditLogDao = auditLogDao;
        this.appSettingsDao = appSettingsDao;
        this.emailService = emailService;
        this.authMiddleware = authMiddleware;
    }

    @Override
    public void handle(HttpExchange exchange) throws IOException {
        String path = exchange.getRequestURI().getPath();
        String method = exchange.getRequestMethod().toUpperCase();

        try {
            if ("/api/admin-passcode/status".equals(path) && "GET".equals(method)) {
                handleAdminPasscodeStatus(exchange);
            } else if ("/api/admin-passcode/setup".equals(path) && "POST".equals(method)) {
                handleAdminPasscodeSetup(exchange);
            } else if ("/api/admin-passcode/verify".equals(path) && "POST".equals(method)) {
                handleAdminPasscodeVerify(exchange);
            } else if ("/api/register".equals(path) && "POST".equals(method)) {
                handleRegister(exchange);
            } else if ("/api/login".equals(path) && "POST".equals(method)) {
                handleLogin(exchange);
            } else if ("/api/verify-mfa".equals(path) && "POST".equals(method)) {
                handleVerifyMfa(exchange);
            } else if ("/api/mfa/email-otp/send".equals(path) && "POST".equals(method)) {
                handleSendEmailOtp(exchange);
            } else if ("/api/sandbox-inbox".equals(path) && "GET".equals(method)) {
                handleSandboxInbox(exchange);
            } else if ("/api/logout".equals(path) && "POST".equals(method)) {
                handleLogout(exchange);
            } else if ("/api/me".equals(path) && "GET".equals(method)) {
                handleMe(exchange);
            } else {
                HttpUtil.sendError(exchange, 405, "Method or endpoint not supported.");
            }
        } catch (IllegalArgumentException e) {
            HttpUtil.sendError(exchange, 400, e.getMessage());
        } catch (SQLException e) {
            e.printStackTrace();
            HttpUtil.sendError(exchange, 500, "Database operation failed.");
        }
    }

    private void handleAdminPasscodeStatus(HttpExchange exchange) throws IOException, SQLException {
        boolean envConfigured = config.getAdminSignupPasscode() != null && !config.getAdminSignupPasscode().isBlank();
        boolean configured = envConfigured || appSettingsDao.getAdminPasscodeHash().isPresent();
        HttpUtil.sendJson(exchange, 200, Map.of("configured", configured));
    }

    private void handleAdminPasscodeSetup(HttpExchange exchange) throws IOException, SQLException {
        if (config.getAdminSignupPasscode() != null && !config.getAdminSignupPasscode().isBlank()) {
            HttpUtil.sendError(exchange, 409, "Admin passcode is already configured by the server.");
            return;
        }
        JsonObject body = HttpUtil.readJsonObject(exchange);
        String passcode = HttpUtil.getString(body, "passcode");
        if (passcode == null || passcode.length() < 4 || passcode.length() > 128) {
            HttpUtil.sendError(exchange, 400, "Admin passcode must be between 4 and 128 characters.");
            return;
        }
        String hash = PasswordUtil.hashPassword(passcode, config.getBcryptCost());
        if (!appSettingsDao.saveAdminPasscodeHashIfUnset(hash)) {
            HttpUtil.sendError(exchange, 409, "Admin passcode is already configured.");
            return;
        }
        auditLogDao.log(null, "ADMIN_PASSCODE_CONFIGURED", "SUCCESS", HttpUtil.getClientIp(exchange),
                "Configured BCrypt hash for Admin signup passcode.");
        String grantToken = TokenUtil.createAdminGrantToken(adminGrantKey, 10 * 60 * 1000L);
        HttpUtil.sendJson(exchange, 201, Map.of(
                "verified", true,
                "configured", true,
                "adminGrantToken", grantToken
        ));
    }

    private void handleAdminPasscodeVerify(HttpExchange exchange) throws IOException, SQLException {
        JsonObject body = HttpUtil.readJsonObject(exchange);
        String passcode = HttpUtil.getString(body, "passcode");
        if (passcode == null || passcode.isEmpty()) {
            HttpUtil.sendError(exchange, 400, "Admin passcode is required.");
            return;
        }
        String envPasscode = config.getAdminSignupPasscode();
        boolean valid;
        if (envPasscode != null && !envPasscode.isBlank()) {
            valid = TokenUtil.constantTimeEquals(passcode, envPasscode);
        } else {
            Optional<String> hashOpt = appSettingsDao.getAdminPasscodeHash();
            if (hashOpt.isEmpty()) {
                HttpUtil.sendError(exchange, 400, "No admin passcode configured yet. Set one first.");
                return;
            }
            valid = PasswordUtil.verifyPassword(passcode, hashOpt.get());
        }
        if (!valid) {
            auditLogDao.log(null, "ADMIN_PASSCODE_FAILED", "BLOCKED", HttpUtil.getClientIp(exchange),
                    "Rejected invalid Admin signup passcode attempt.");
            HttpUtil.sendError(exchange, 401, "Incorrect admin passcode. Admin option remains locked.");
            return;
        }
        String grantToken = TokenUtil.createAdminGrantToken(adminGrantKey, 10 * 60 * 1000L);
        HttpUtil.sendJson(exchange, 200, Map.of("verified", true, "adminGrantToken", grantToken));
    }

    private void handleRegister(HttpExchange exchange) throws IOException, SQLException {
        JsonObject body = HttpUtil.readJsonObject(exchange);
        String username = HttpUtil.getString(body, "username");
        String email = HttpUtil.getString(body, "email");
        String password = HttpUtil.getString(body, "password");
        String role = HttpUtil.getString(body, "role");
        String adminGrantToken = HttpUtil.getString(body, "adminGrantToken");

        if (username == null || username.length() < 2 || username.length() > 64) {
            HttpUtil.sendError(exchange, 400, "Username must be between 2 and 64 characters.");
            return;
        }
        if (email == null || !EMAIL_PATTERN.matcher(email.toLowerCase()).matches()) {
            HttpUtil.sendError(exchange, 400, "Valid email address is required.");
            return;
        }
        if (!PasswordUtil.isStrongPassword(password)) {
            HttpUtil.sendError(exchange, 400,
                    "Password must be 8+ characters with uppercase, lowercase, digit, and symbol.");
            return;
        }
        if ("ADMIN".equalsIgnoreCase(role) && !TokenUtil.verifyAdminGrantToken(adminGrantToken, adminGrantKey)) {
            HttpUtil.sendError(exchange, 403,
                    "Valid admin passcode verification is required to register an Admin account.");
            return;
        }

        String normalizedEmail = email.toLowerCase();
        if (userDao.findByEmail(normalizedEmail).isPresent() || userDao.findByUsername(username).isPresent()) {
            HttpUtil.sendError(exchange, 409, "An account with this email or username already exists.");
            return;
        }

        String passwordHash = PasswordUtil.hashPassword(password, config.getBcryptCost());
        long userId = userDao.createUser(username, normalizedEmail, passwordHash, role);

        List<String> plainCodes = TokenUtil.generateBackupCodes(8);
        List<String> codeHashes = plainCodes.stream().map(TokenUtil::hashCodeWithSalt).toList();
        backupCodeDao.replaceUserCodes(userId, codeHashes);

        String ip = HttpUtil.getClientIp(exchange);
        String ua = HttpUtil.getUserAgent(exchange);
        String sessionToken = TokenUtil.generateSessionToken();
        Timestamp expiresAt = Timestamp.from(Instant.now().plus(config.getSessionHours(), ChronoUnit.HOURS));
        sessionDao.createSession(sessionToken, userId, ip, ua, false, expiresAt);

        auditLogDao.log(userId, "REGISTER", "SUCCESS", ip,
                "Registered account with BCrypt(cost=" + config.getBcryptCost() + ") and 8 backup codes.");

        User user = userDao.findById(userId).orElseThrow();
        Map<String, Object> res = new LinkedHashMap<>();
        res.put("token", sessionToken);
        res.put("user", HttpUtil.sanitizeUser(user, plainCodes.size()));
        res.put("backupCodes", plainCodes);
        HttpUtil.sendJson(exchange, 201, res);
    }

    private void handleLogin(HttpExchange exchange) throws IOException, SQLException {
        JsonObject body = HttpUtil.readJsonObject(exchange);
        String email = HttpUtil.getString(body, "email");
        String password = HttpUtil.getString(body, "password");

        if (email == null || password == null) {
            HttpUtil.sendError(exchange, 400, "Email and password are required.");
            return;
        }

        String ip = HttpUtil.getClientIp(exchange);
        String ua = HttpUtil.getUserAgent(exchange);
        Optional<User> userOpt = userDao.findByEmail(email.toLowerCase());

        if (userOpt.isEmpty()) {
            auditLogDao.log(null, "LOGIN_FAILED", "FAILED", ip, "Unknown email login attempt.");
            HttpUtil.sendError(exchange, 401, "Invalid email or password.");
            return;
        }

        User user = userOpt.get();
        if (!user.isActive()) {
            auditLogDao.log(user.getId(), "LOGIN_BLOCKED", "BLOCKED", ip, "Account is deactivated.");
            HttpUtil.sendError(exchange, 403, "Account is inactive.");
            return;
        }

        Timestamp now = Timestamp.from(Instant.now());
        if (user.getLockedUntil() != null && user.getLockedUntil().after(now)) {
            long secs = Math.max(1, (user.getLockedUntil().getTime() - now.getTime()) / 1000L);
            auditLogDao.log(user.getId(), "ACCOUNT_LOCK", "BLOCKED", ip,
                    "Blocked login while lockout active (" + secs + "s remaining).");
            Map<String, Object> err = new LinkedHashMap<>();
            err.put("error", "Account locked due to failed attempts. Try again in " + secs + "s.");
            err.put("lockedUntil", user.getLockedUntil().getTime());
            HttpUtil.sendJson(exchange, 423, err);
            return;
        }

        if (!PasswordUtil.verifyPassword(password, user.getPasswordHash())) {
            int nextFailed = (user.getLockedUntil() != null && !user.getLockedUntil().after(now))
                    ? 1
                    : user.getFailedAttempts() + 1;

            if (nextFailed >= config.getMaxFailedAttempts()) {
                Timestamp lockUntil = Timestamp.from(
                        Instant.now().plus(config.getLockoutMinutes(), ChronoUnit.MINUTES));
                userDao.recordFailedAttempt(user.getId(), nextFailed, lockUntil);
                auditLogDao.log(user.getId(), "ACCOUNT_LOCK", "BLOCKED", ip,
                        "Account locked for " + config.getLockoutMinutes() + " minutes after " + nextFailed + " failed attempts.");
                Map<String, Object> err = new LinkedHashMap<>();
                err.put("error", "Account locked for " + config.getLockoutMinutes() + " minutes after "
                        + config.getMaxFailedAttempts() + " failed login attempts.");
                err.put("lockedUntil", lockUntil.getTime());
                HttpUtil.sendJson(exchange, 423, err);
            } else {
                userDao.recordFailedAttempt(user.getId(), nextFailed, null);
                int remaining = config.getMaxFailedAttempts() - nextFailed;
                auditLogDao.log(user.getId(), "LOGIN_FAILED", "FAILED", ip,
                        "Invalid password (" + nextFailed + "/" + config.getMaxFailedAttempts() + ").");
                HttpUtil.sendError(exchange, 401,
                        "Invalid email or password. " + remaining + " attempt(s) remaining before lockout.");
            }
            return;
        }

        // Password verified: reset lockout and create session row (is_mfa_verified = FALSE)
        userDao.resetLockout(user.getId());
        String sessionToken = TokenUtil.generateSessionToken();
        Timestamp expiresAt = Timestamp.from(Instant.now().plus(config.getSessionHours(), ChronoUnit.HOURS));
        sessionDao.createSession(sessionToken, user.getId(), ip, ua, false, expiresAt);

        auditLogDao.log(user.getId(), "LOGIN_FACTOR_1", "SUCCESS", ip,
                "Primary BCrypt password verified from " + HttpUtil.parseDeviceLabel(ua) + ".");

        int unusedBackupCount = backupCodeDao.countUnused(user.getId());
        Map<String, Object> res = new LinkedHashMap<>();
        res.put("token", sessionToken);

        if (user.isMfaConfigured()) {
            List<String> methods = new ArrayList<>();
            if (user.isTotpEnabled()) methods.add("totp");
            if (user.isEmailOtpEnabled()) methods.add("email_otp");
            if (unusedBackupCount > 0) methods.add("backup_code");

            res.put("mfaRequired", true);
            res.put("availableMethods", methods);
            res.put("maskedEmail", maskEmail(user.getEmail()));
        } else {
            res.put("mfaRequired", false);
            res.put("user", HttpUtil.sanitizeUser(user, unusedBackupCount));
        }

        HttpUtil.sendJson(exchange, 200, res);
    }

    private void handleSendEmailOtp(HttpExchange exchange) throws IOException, SQLException {
        AuthMiddleware.AuthContext ctx = authMiddleware.requireAnyActiveSession(exchange);
        if (ctx == null) return;

        User user = ctx.user();
        if (!user.isEmailOtpEnabled()) {
            HttpUtil.sendError(exchange, 400, "Email OTP is not enabled for this account.");
            return;
        }

        String otp = TokenUtil.generateNumericOtp(6);
        String otpHash = TokenUtil.hashCodeWithSalt(otp);
        long serverNowMs = System.currentTimeMillis();
        long ttlSeconds = Math.max(60L, config.getOtpExpiryMinutes() * 60L);
        long expiresAtMs = serverNowMs + (ttlSeconds * 1000L);
        otpDao.createChallenge(user.getId(), otpHash, new Timestamp(expiresAtMs));
        emailService.sendOtpEmail(user.getId(), user.getEmail(), otp, expiresAtMs);

        auditLogDao.log(user.getId(), "EMAIL_OTP_SENT", "SUCCESS", HttpUtil.getClientIp(exchange),
                "Issued " + ttlSeconds + "-second Email OTP challenge.");

        boolean smtpConfigured = emailService.isSmtpConfigured();
        Map<String, Object> res = new LinkedHashMap<>();
        res.put("sent", true);
        res.put("maskedEmail", maskEmail(user.getEmail()));
        res.put("serverNow", serverNowMs);
        res.put("expiresAt", expiresAtMs);
        res.put("ttlSeconds", ttlSeconds);
        res.put("deliveryMode", smtpConfigured ? "smtp" : "sandbox");
        res.put("message", smtpConfigured
                ? "6-digit verification code sent via SMTP (" + ttlSeconds + "s validity)."
                : "6-digit verification code generated (" + ttlSeconds + "s window). SMTP is not configured, so the code was delivered to the Console / Local Mail Fallback below.");
        HttpUtil.sendJson(exchange, 200, res);
    }

    private void handleSandboxInbox(HttpExchange exchange) throws IOException, SQLException {
        AuthMiddleware.AuthContext ctx = authMiddleware.requireAnyActiveSession(exchange);
        if (ctx == null) return;

        Map<String, Object> res = new LinkedHashMap<>();
        res.put("messages", emailService.getSandboxInbox(ctx.user().getId()));
        HttpUtil.sendJson(exchange, 200, res);
    }

    private void handleVerifyMfa(HttpExchange exchange) throws IOException, SQLException {
        AuthMiddleware.AuthContext ctx = authMiddleware.requireAnyActiveSession(exchange);
        if (ctx == null) return;

        JsonObject body = HttpUtil.readJsonObject(exchange);
        String method = HttpUtil.getString(body, "method");
        String code = HttpUtil.getString(body, "code");
        if (method == null || code == null) {
            HttpUtil.sendError(exchange, 400, "Verification method and code are required.");
            return;
        }

        User user = ctx.user();
        String ip = HttpUtil.getClientIp(exchange);

        switch (method) {
            case "totp" -> {
                if (!user.isTotpEnabled() || user.getTotpSecret() == null) {
                    HttpUtil.sendError(exchange, 400, "TOTP Authenticator is not enabled.");
                    return;
                }
                TotpUtil.VerificationResult check = TotpUtil.verifyCode(
                        user.getId(), user.getTotpSecret(), code, true);
                if (check.replayed()) {
                    auditLogDao.log(user.getId(), "MFA_VERIFY", "BLOCKED", ip,
                            "Blocked replayed TOTP token within same 30-second step.");
                    HttpUtil.sendError(exchange, 401,
                            "Code already used. Wait for the next 30-second authenticator token.");
                    return;
                }
                if (!check.valid()) {
                    auditLogDao.log(user.getId(), "MFA_VERIFY", "FAILED", ip,
                            "Invalid 6-digit TOTP verification code.");
                    HttpUtil.sendError(exchange, 401, "Invalid 6-digit authenticator code.");
                    return;
                }
            }
            case "email_otp" -> {
                if (!user.isEmailOtpEnabled()) {
                    HttpUtil.sendError(exchange, 400, "Email OTP is not enabled.");
                    return;
                }
                Optional<OtpChallenge> challengeOpt = otpDao.findLatestActive(user.getId());
                if (challengeOpt.isEmpty()) {
                    HttpUtil.sendError(exchange, 401, "Email OTP expired or not requested.");
                    return;
                }
                OtpChallenge challenge = challengeOpt.get();
                if (!TokenUtil.verifySaltedCode(code.replaceAll("\\s+", ""), challenge.getOtpCode())) {
                    auditLogDao.log(user.getId(), "MFA_VERIFY", "FAILED", ip,
                            "Invalid Email OTP submitted.");
                    HttpUtil.sendError(exchange, 401, "Invalid Email OTP verification code.");
                    return;
                }
                otpDao.markUsed(challenge.getId());
            }
            case "backup_code" -> {
                List<BackupCode> unused = backupCodeDao.findUnusedByUser(user.getId());
                Optional<BackupCode> matched = unused.stream()
                        .filter(bc -> TokenUtil.verifySaltedCode(code, bc.getCodeHash()))
                        .findFirst();
                if (matched.isEmpty()) {
                    auditLogDao.log(user.getId(), "MFA_VERIFY", "FAILED", ip,
                            "Invalid or already redeemed backup code.");
                    HttpUtil.sendError(exchange, 401, "Invalid or already used backup code.");
                    return;
                }
                backupCodeDao.markUsed(matched.get().getId());
                auditLogDao.log(user.getId(), "BACKUP_CODE_USED", "SUCCESS", ip,
                        "Single-use emergency backup code redeemed.");
            }
            default -> {
                HttpUtil.sendError(exchange, 400, "Unsupported MFA method.");
                return;
            }
        }

        sessionDao.markMfaVerified(ctx.session().getSessionToken());
        auditLogDao.log(user.getId(), "MFA_VERIFY", "SUCCESS", ip,
                "Second-factor authentication verified via " + method.toUpperCase() + ".");

        int unusedBackupCount = backupCodeDao.countUnused(user.getId());
        Map<String, Object> res = new LinkedHashMap<>();
        res.put("verified", true);
        res.put("token", ctx.session().getSessionToken());
        res.put("user", HttpUtil.sanitizeUser(user, unusedBackupCount));
        HttpUtil.sendJson(exchange, 200, res);
    }

    private void handleLogout(HttpExchange exchange) throws IOException, SQLException {
        AuthMiddleware.AuthContext ctx = authMiddleware.requireAnyActiveSession(exchange);
        if (ctx == null) return;

        sessionDao.revokeSession(ctx.session().getSessionToken(), ctx.user().getId());
        auditLogDao.log(ctx.user().getId(), "LOGOUT", "SUCCESS", HttpUtil.getClientIp(exchange),
                "Signed out and terminated active session.");
        HttpUtil.sendJson(exchange, 200, Map.of("ok", true));
    }

    private void handleMe(HttpExchange exchange) throws IOException, SQLException {
        AuthMiddleware.AuthContext ctx = authMiddleware.requireVerifiedSession(exchange);
        if (ctx == null) return;

        int unusedBackupCount = backupCodeDao.countUnused(ctx.user().getId());
        HttpUtil.sendJson(exchange, 200, Map.of(
                "user", HttpUtil.sanitizeUser(ctx.user(), unusedBackupCount)
        ));
    }

    private static String maskEmail(String email) {
        int at = email.indexOf('@');
        if (at <= 1) return email;
        String local = email.substring(0, at);
        String domain = email.substring(at);
        return local.substring(0, Math.min(2, local.length())) + "***" + domain;
    }
}
