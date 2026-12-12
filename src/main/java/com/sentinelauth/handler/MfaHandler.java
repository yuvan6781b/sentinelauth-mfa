package com.sentinelauth.handler;

import com.google.gson.JsonObject;
import com.sentinelauth.dao.AuditLogDao;
import com.sentinelauth.dao.BackupCodeDao;
import com.sentinelauth.dao.SessionDao;
import com.sentinelauth.dao.UserDao;
import com.sentinelauth.http.AuthMiddleware;
import com.sentinelauth.http.HttpUtil;
import com.sentinelauth.model.BackupCode;
import com.sentinelauth.model.User;
import com.sentinelauth.security.PasswordUtil;
import com.sentinelauth.security.TokenUtil;
import com.sentinelauth.security.TotpUtil;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;

import java.io.IOException;
import java.sql.SQLException;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

public class MfaHandler implements HttpHandler {
    private final UserDao userDao;
    private final SessionDao sessionDao;
    private final BackupCodeDao backupCodeDao;
    private final AuditLogDao auditLogDao;
    private final AuthMiddleware authMiddleware;

    public MfaHandler(UserDao userDao, SessionDao sessionDao, BackupCodeDao backupCodeDao,
                      AuditLogDao auditLogDao, AuthMiddleware authMiddleware) {
        this.userDao = userDao;
        this.sessionDao = sessionDao;
        this.backupCodeDao = backupCodeDao;
        this.auditLogDao = auditLogDao;
        this.authMiddleware = authMiddleware;
    }

    @Override
    public void handle(HttpExchange exchange) throws IOException {
        AuthMiddleware.AuthContext ctx;
        try {
            ctx = authMiddleware.requireVerifiedSession(exchange);
        } catch (SQLException e) {
            HttpUtil.sendError(exchange, 500, "Authentication check failed.");
            return;
        }
        if (ctx == null) return;

        String path = exchange.getRequestURI().getPath();
        String method = exchange.getRequestMethod().toUpperCase();
        if (!"POST".equals(method)) {
            HttpUtil.sendError(exchange, 405, "POST method required.");
            return;
        }

        try {
            switch (path) {
                case "/api/mfa/totp/setup" -> handleTotpSetup(exchange, ctx);
                case "/api/mfa/totp/enable" -> handleTotpEnable(exchange, ctx);
                case "/api/mfa/totp/disable" -> handleTotpDisable(exchange, ctx);
                case "/api/mfa/email/toggle" -> handleEmailToggle(exchange, ctx);
                case "/api/mfa/backup-codes/regenerate" -> handleRegenerateCodes(exchange, ctx);
                default -> HttpUtil.sendError(exchange, 404, "MFA route not found.");
            }
        } catch (IllegalArgumentException e) {
            HttpUtil.sendError(exchange, 400, e.getMessage());
        } catch (SQLException e) {
            e.printStackTrace();
            HttpUtil.sendError(exchange, 500, "Database operation failed.");
        }
    }

    private void handleTotpSetup(HttpExchange exchange, AuthMiddleware.AuthContext ctx)
            throws IOException, SQLException {
        User user = ctx.user();
        String secret = TotpUtil.generateSecret();
        userDao.savePendingOrActiveTotp(user.getId(), secret, user.isTotpEnabled());
        String otpauthUri = TotpUtil.buildOtpAuthUri("SentinelAuth", user.getEmail(), secret);

        Map<String, Object> res = new LinkedHashMap<>();
        res.put("secret", secret);
        res.put("otpauthUri", otpauthUri);
        res.put("qrRows", TotpUtil.buildQrRows(otpauthUri));
        res.put("issuer", "SentinelAuth");
        res.put("digits", 6);
        res.put("periodSeconds", 30);
        HttpUtil.sendJson(exchange, 200, res);
    }

    private void handleTotpEnable(HttpExchange exchange, AuthMiddleware.AuthContext ctx)
            throws IOException, SQLException {
        JsonObject body = HttpUtil.readJsonObject(exchange);
        String code = HttpUtil.getString(body, "code");
        User user = ctx.user();

        if (code == null || user.getTotpSecret() == null) {
            HttpUtil.sendError(exchange, 400, "Start TOTP setup and enter the 6-digit code.");
            return;
        }

        TotpUtil.VerificationResult check = TotpUtil.verifyCode(user.getId(), user.getTotpSecret(), code, false);
        if (!check.valid()) {
            HttpUtil.sendError(exchange, 401, "Invalid 6-digit authenticator code.");
            return;
        }

        userDao.savePendingOrActiveTotp(user.getId(), user.getTotpSecret(), true);
        sessionDao.markMfaVerified(ctx.session().getSessionToken());
        auditLogDao.log(user.getId(), "TOTP_ENROLLED", "SUCCESS", HttpUtil.getClientIp(exchange),
                "Enrolled RFC 6238 Authenticator App TOTP.");

        User updated = userDao.findById(user.getId()).orElseThrow();
        int backupCount = backupCodeDao.countUnused(user.getId());
        HttpUtil.sendJson(exchange, 200, Map.of(
                "user", HttpUtil.sanitizeUser(updated, backupCount)
        ));
    }

    private void handleTotpDisable(HttpExchange exchange, AuthMiddleware.AuthContext ctx)
            throws IOException, SQLException {
        JsonObject body = HttpUtil.readJsonObject(exchange);
        String password = HttpUtil.getString(body, "password");
        String code = HttpUtil.getString(body, "code");
        User user = ctx.user();

        if (password == null || code == null) {
            HttpUtil.sendError(exchange, 400, "Current password and TOTP or backup code required.");
            return;
        }
        if (!PasswordUtil.verifyPassword(password, user.getPasswordHash())) {
            HttpUtil.sendError(exchange, 401, "Current password is incorrect.");
            return;
        }

        boolean verified = TotpUtil.verifyCode(user.getId(), user.getTotpSecret(), code, true).valid();
        if (!verified) {
            List<BackupCode> unused = backupCodeDao.findUnusedByUser(user.getId());
            for (BackupCode bc : unused) {
                if (TokenUtil.verifySaltedCode(code, bc.getCodeHash())) {
                    backupCodeDao.markUsed(bc.getId());
                    verified = true;
                    break;
                }
            }
        }
        if (!verified) {
            HttpUtil.sendError(exchange, 401, "Invalid authenticator or backup code.");
            return;
        }

        userDao.savePendingOrActiveTotp(user.getId(), null, false);
        auditLogDao.log(user.getId(), "TOTP_DISABLED", "SUCCESS", HttpUtil.getClientIp(exchange),
                "Disabled Authenticator App TOTP.");

        User updated = userDao.findById(user.getId()).orElseThrow();
        int backupCount = backupCodeDao.countUnused(user.getId());
        HttpUtil.sendJson(exchange, 200, Map.of("user", HttpUtil.sanitizeUser(updated, backupCount)));
    }

    private void handleEmailToggle(HttpExchange exchange, AuthMiddleware.AuthContext ctx)
            throws IOException, SQLException {
        JsonObject body = HttpUtil.readJsonObject(exchange);
        String password = HttpUtil.getString(body, "password");
        boolean enabled = HttpUtil.getBoolean(body, "enabled", false);
        User user = ctx.user();

        if (password == null || !PasswordUtil.verifyPassword(password, user.getPasswordHash())) {
            HttpUtil.sendError(exchange, 401, "Current password is incorrect.");
            return;
        }

        userDao.setEmailOtpEnabled(user.getId(), enabled);
        if (enabled) {
            sessionDao.markMfaVerified(ctx.session().getSessionToken());
        }
        auditLogDao.log(user.getId(), enabled ? "EMAIL_MFA_ENABLED" : "EMAIL_MFA_DISABLED", "SUCCESS",
                HttpUtil.getClientIp(exchange),
                enabled ? "Enabled Email OTP secondary factor." : "Disabled Email OTP secondary factor.");

        User updated = userDao.findById(user.getId()).orElseThrow();
        int backupCount = backupCodeDao.countUnused(user.getId());
        HttpUtil.sendJson(exchange, 200, Map.of("user", HttpUtil.sanitizeUser(updated, backupCount)));
    }

    private void handleRegenerateCodes(HttpExchange exchange, AuthMiddleware.AuthContext ctx)
            throws IOException, SQLException {
        JsonObject body = HttpUtil.readJsonObject(exchange);
        String password = HttpUtil.getString(body, "password");
        User user = ctx.user();

        if (password == null || !PasswordUtil.verifyPassword(password, user.getPasswordHash())) {
            HttpUtil.sendError(exchange, 401, "Current password is incorrect.");
            return;
        }

        List<String> plainCodes = TokenUtil.generateBackupCodes(8);
        List<String> hashes = plainCodes.stream().map(TokenUtil::hashCodeWithSalt).toList();
        backupCodeDao.replaceUserCodes(user.getId(), hashes);

        auditLogDao.log(user.getId(), "BACKUP_CODES_REGENERATED", "SUCCESS",
                HttpUtil.getClientIp(exchange), "Generated 8 fresh single-use emergency backup codes.");

        User updated = userDao.findById(user.getId()).orElseThrow();
        Map<String, Object> res = new LinkedHashMap<>();
        res.put("user", HttpUtil.sanitizeUser(updated, plainCodes.size()));
        res.put("backupCodes", plainCodes);
        HttpUtil.sendJson(exchange, 200, res);
    }
}
