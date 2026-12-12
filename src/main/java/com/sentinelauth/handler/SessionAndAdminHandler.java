package com.sentinelauth.handler;

import com.google.gson.JsonObject;
import com.sentinelauth.config.AppConfig;
import com.sentinelauth.dao.AuditLogDao;
import com.sentinelauth.dao.SessionDao;
import com.sentinelauth.dao.UserDao;
import com.sentinelauth.dao.VaultDao;
import com.sentinelauth.http.AuthMiddleware;
import com.sentinelauth.http.HttpUtil;
import com.sentinelauth.model.AuditLog;
import com.sentinelauth.model.User;
import com.sentinelauth.model.UserSession;
import com.sentinelauth.security.PasswordUtil;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;

import java.io.IOException;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

public class SessionAndAdminHandler implements HttpHandler {
    private final AppConfig config;
    private final UserDao userDao;
    private final SessionDao sessionDao;
    private final AuditLogDao auditLogDao;
    private final VaultDao vaultDao;
    private final AuthMiddleware authMiddleware;

    public SessionAndAdminHandler(AppConfig config, UserDao userDao, SessionDao sessionDao,
                                  AuditLogDao auditLogDao, VaultDao vaultDao, AuthMiddleware authMiddleware) {
        this.config = config;
        this.userDao = userDao;
        this.sessionDao = sessionDao;
        this.auditLogDao = auditLogDao;
        this.vaultDao = vaultDao;
        this.authMiddleware = authMiddleware;
    }

    @Override
    public void handle(HttpExchange exchange) throws IOException {
        String path = exchange.getRequestURI().getPath();
        String method = exchange.getRequestMethod().toUpperCase();

        try {
            if ("/api/user/sessions".equals(path) && "GET".equals(method)) {
                handleListSessions(exchange);
            } else if ("/api/user/sessions/revoke".equals(path) && "POST".equals(method)) {
                handleRevokeSession(exchange);
            } else if ("/api/user/password".equals(path) && "POST".equals(method)) {
                handleChangePassword(exchange);
            } else if ("/api/user/logs".equals(path) && "GET".equals(method)) {
                handleUserLogs(exchange);
            } else if ("/api/user/vault".equals(path) && "GET".equals(method)) {
                handleGetVault(exchange);
            } else if ("/api/user/vault/profile".equals(path) && "POST".equals(method)) {
                handleUpdateVaultProfile(exchange);
            } else if ("/api/user/vault/score".equals(path) && "POST".equals(method)) {
                handleRecordVaultScore(exchange);
            } else if ("/api/admin/logs".equals(path) && "GET".equals(method)) {
                handleAdminLogs(exchange);
            } else if ("/api/admin/users".equals(path) && "GET".equals(method)) {
                handleAdminUsers(exchange);
            } else if ("/api/admin/unlock".equals(path) && "POST".equals(method)) {
                handleAdminUnlock(exchange);
            } else {
                HttpUtil.sendError(exchange, 404, "Endpoint not found.");
            }
        } catch (IllegalArgumentException e) {
            HttpUtil.sendError(exchange, 400, e.getMessage());
        } catch (SQLException e) {
            e.printStackTrace();
            HttpUtil.sendError(exchange, 500, "Database operation failed.");
        }
    }

    private void handleListSessions(HttpExchange exchange) throws IOException, SQLException {
        AuthMiddleware.AuthContext ctx = authMiddleware.requireVerifiedSession(exchange);
        if (ctx == null) return;

        String currentToken = ctx.session().getSessionToken();
        List<UserSession> rows = sessionDao.findByUserId(ctx.user().getId());
        List<Map<String, Object>> out = new ArrayList<>();
        long nowMs = System.currentTimeMillis();

        for (UserSession s : rows) {
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("sessionToken", s.getSessionToken());
            item.put("deviceLabel", HttpUtil.parseDeviceLabel(s.getUserAgent()));
            item.put("ipAddress", s.getIpAddress());
            item.put("userAgent", s.getUserAgent());
            item.put("isMfaVerified", s.isMfaVerified());
            item.put("isCurrent", s.getSessionToken().equals(currentToken));
            item.put("isExpired", s.getExpiresAt().getTime() <= nowMs);
            item.put("createdAt", s.getCreatedAt().getTime());
            item.put("expiresAt", s.getExpiresAt().getTime());
            out.add(item);
        }

        HttpUtil.sendJson(exchange, 200, Map.of("sessions", out));
    }

    private void handleRevokeSession(HttpExchange exchange) throws IOException, SQLException {
        AuthMiddleware.AuthContext ctx = authMiddleware.requireVerifiedSession(exchange);
        if (ctx == null) return;

        JsonObject body = HttpUtil.readJsonObject(exchange);
        boolean revokeOthers = HttpUtil.getBoolean(body, "revokeOthers", false);
        String ip = HttpUtil.getClientIp(exchange);

        if (revokeOthers) {
            int count = sessionDao.revokeOtherSessions(ctx.user().getId(), ctx.session().getSessionToken());
            auditLogDao.log(ctx.user().getId(), "SESSIONS_REVOKED_ALL", "SUCCESS", ip,
                    "Revoked " + count + " other active device session(s).");
            HttpUtil.sendJson(exchange, 200, Map.of("revokedCount", count));
            return;
        }

        String targetToken = HttpUtil.getString(body, "sessionToken");
        if (targetToken == null) {
            HttpUtil.sendError(exchange, 400, "sessionToken is required.");
            return;
        }

        boolean deleted = sessionDao.revokeSession(targetToken, ctx.user().getId());
        if (!deleted) {
            HttpUtil.sendError(exchange, 404, "Session not found.");
            return;
        }

        auditLogDao.log(ctx.user().getId(), "SESSION_REVOKED", "SUCCESS", ip,
                "Revoked device session via Security Console.");
        HttpUtil.sendJson(exchange, 200, Map.of("ok", true));
    }

    private void handleChangePassword(HttpExchange exchange) throws IOException, SQLException {
        AuthMiddleware.AuthContext ctx = authMiddleware.requireVerifiedSession(exchange);
        if (ctx == null) return;

        JsonObject body = HttpUtil.readJsonObject(exchange);
        String currentPassword = HttpUtil.getString(body, "currentPassword");
        String newPassword = HttpUtil.getString(body, "newPassword");
        boolean revokeOthers = HttpUtil.getBoolean(body, "revokeOthers", true);

        if (currentPassword == null || !PasswordUtil.verifyPassword(currentPassword, ctx.user().getPasswordHash())) {
            HttpUtil.sendError(exchange, 401, "Current password is incorrect.");
            return;
        }
        if (!PasswordUtil.isStrongPassword(newPassword)) {
            HttpUtil.sendError(exchange, 400,
                    "New password must be 8+ characters with uppercase, lowercase, digit, and symbol.");
            return;
        }

        String newHash = PasswordUtil.hashPassword(newPassword, config.getBcryptCost());
        userDao.updatePassword(ctx.user().getId(), newHash);
        if (revokeOthers) {
            sessionDao.revokeOtherSessions(ctx.user().getId(), ctx.session().getSessionToken());
        }

        auditLogDao.log(ctx.user().getId(), "PASSWORD_CHANGED", "SUCCESS", HttpUtil.getClientIp(exchange),
                "Password re-hashed with BCrypt(cost=" + config.getBcryptCost() + ").");
        HttpUtil.sendJson(exchange, 200, Map.of("ok", true));
    }

    private void handleUserLogs(HttpExchange exchange) throws IOException, SQLException {
        AuthMiddleware.AuthContext ctx = authMiddleware.requireVerifiedSession(exchange);
        if (ctx == null) return;

        List<AuditLog> logs = auditLogDao.findRecentByUser(ctx.user().getId(), 150);
        HttpUtil.sendJson(exchange, 200, Map.of("logs", formatLogs(logs)));
    }

    private void handleGetVault(HttpExchange exchange) throws IOException, SQLException {
        AuthMiddleware.AuthContext ctx = authMiddleware.requireVerifiedSession(exchange);
        if (ctx == null) return;

        Map<String, Object> vault = vaultDao.getOrCreateVault(
                ctx.user().getId(), ctx.user().getUsername(), ctx.user().getRole());
        HttpUtil.sendJson(exchange, 200, Map.of("vault", vault));
    }

    private void handleUpdateVaultProfile(HttpExchange exchange) throws IOException, SQLException {
        AuthMiddleware.AuthContext ctx = authMiddleware.requireVerifiedSession(exchange);
        if (ctx == null) return;

        JsonObject body = HttpUtil.readJsonObject(exchange);
        String displayName = HttpUtil.getString(body, "displayName");
        String vaultTitle = HttpUtil.getString(body, "vaultTitle");
        String bio = HttpUtil.getString(body, "bio");

        if (displayName == null || displayName.length() < 2 || displayName.length() > 80) {
            HttpUtil.sendError(exchange, 400, "Display name must be between 2 and 80 characters.");
            return;
        }
        if (vaultTitle == null || vaultTitle.isEmpty() || vaultTitle.length() > 60) {
            HttpUtil.sendError(exchange, 400, "Vault title is required (max 60 chars).");
            return;
        }
        if (bio == null || bio.isEmpty()) {
            bio = "Protected by SentinelAuth multifactor authentication.";
        } else if (bio.length() > 240) {
            HttpUtil.sendError(exchange, 400, "Bio must be 240 characters or less.");
            return;
        }

        Map<String, Object> vault = vaultDao.updateProfile(
                ctx.user().getId(), displayName, vaultTitle, bio, ctx.user().getRole());
        auditLogDao.log(ctx.user().getId(), "VAULT_PROFILE_UPDATED", "SUCCESS",
                HttpUtil.getClientIp(exchange), "Updated protected Vault profile (" + vaultTitle + ").");
        HttpUtil.sendJson(exchange, 200, Map.of("vault", vault));
    }

    private void handleRecordVaultScore(HttpExchange exchange) throws IOException, SQLException {
        AuthMiddleware.AuthContext ctx = authMiddleware.requireVerifiedSession(exchange);
        if (ctx == null) return;

        JsonObject body = HttpUtil.readJsonObject(exchange);
        if (!body.has("score") || body.get("score").isJsonNull()) {
            HttpUtil.sendError(exchange, 400, "Game score is required.");
            return;
        }

        int score = body.get("score").getAsInt();
        if (score < 0 || score > 25000) {
            HttpUtil.sendError(exchange, 400, "Game score must be between 0 and 25000.");
            return;
        }

        Map<String, Object> vault = vaultDao.recordGameScore(
                ctx.user().getId(), ctx.user().getUsername(), ctx.user().getRole(), score);
        auditLogDao.log(ctx.user().getId(), "VAULT_GAME_SCORED", "SUCCESS",
                HttpUtil.getClientIp(exchange), "Saved Reflex Vault score: +" + score + " pts.");
        HttpUtil.sendJson(exchange, 200, Map.of("vault", vault, "earnedPoints", score));
    }

    private void handleAdminLogs(HttpExchange exchange) throws IOException, SQLException {
        AuthMiddleware.AuthContext ctx = authMiddleware.requireAdminSession(exchange);
        if (ctx == null) return;

        List<AuditLog> logs = auditLogDao.findRecentAll(200);
        HttpUtil.sendJson(exchange, 200, Map.of("logs", formatLogs(logs)));
    }

    private void handleAdminUsers(HttpExchange exchange) throws IOException, SQLException {
        AuthMiddleware.AuthContext ctx = authMiddleware.requireAdminSession(exchange);
        if (ctx == null) return;

        Timestamp now = Timestamp.from(Instant.now());
        List<Map<String, Object>> users = new ArrayList<>();
        for (User u : userDao.listAllUsers()) {
            boolean locked = u.getLockedUntil() != null && u.getLockedUntil().after(now);
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("id", u.getId());
            row.put("username", u.getUsername());
            row.put("email", u.getEmail());
            row.put("role", u.getRole());
            row.put("failedAttempts", u.getFailedAttempts());
            row.put("lockedUntil", locked ? u.getLockedUntil().getTime() : null);
            row.put("mfaConfigured", u.isMfaConfigured());
            users.add(row);
        }
        HttpUtil.sendJson(exchange, 200, Map.of("users", users));
    }

    private void handleAdminUnlock(HttpExchange exchange) throws IOException, SQLException {
        AuthMiddleware.AuthContext ctx = authMiddleware.requireAdminSession(exchange);
        if (ctx == null) return;

        JsonObject body = HttpUtil.readJsonObject(exchange);
        if (!body.has("userId") || body.get("userId").isJsonNull()) {
            HttpUtil.sendError(exchange, 400, "userId is required.");
            return;
        }

        long targetUserId = body.get("userId").getAsLong();
        if (userDao.findById(targetUserId).isEmpty()) {
            HttpUtil.sendError(exchange, 404, "User not found.");
            return;
        }

        userDao.resetLockout(targetUserId);
        auditLogDao.log(targetUserId, "ACCOUNT_UNLOCKED", "SUCCESS", HttpUtil.getClientIp(exchange),
                "Account unlocked by admin " + ctx.user().getEmail() + ".");
        HttpUtil.sendJson(exchange, 200, Map.of("ok", true));
    }

    private static List<Map<String, Object>> formatLogs(List<AuditLog> logs) {
        List<Map<String, Object>> list = new ArrayList<>(logs.size());
        for (AuditLog log : logs) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("id", log.getId());
            row.put("userId", log.getUserId());
            row.put("email", log.getEmail());
            row.put("action", log.getAction());
            row.put("status", log.getStatus());
            row.put("ipAddress", log.getIpAddress());
            row.put("details", log.getDetails());
            row.put("createdAt", log.getCreatedAt().getTime());
            list.add(row);
        }
        return list;
    }
}
