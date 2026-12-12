package com.sentinelauth.http;

import com.sentinelauth.dao.SessionDao;
import com.sentinelauth.dao.UserDao;
import com.sentinelauth.model.User;
import com.sentinelauth.model.UserSession;
import com.sun.net.httpserver.HttpExchange;

import java.io.IOException;
import java.sql.SQLException;
import java.util.Optional;

public class AuthMiddleware {
    public record AuthContext(User user, UserSession session) {}

    private final SessionDao sessionDao;
    private final UserDao userDao;

    public AuthMiddleware(SessionDao sessionDao, UserDao userDao) {
        this.sessionDao = sessionDao;
        this.userDao = userDao;
    }

    public AuthContext requireVerifiedSession(HttpExchange exchange) throws IOException, SQLException {
        return authenticate(exchange, true, false);
    }

    public AuthContext requireAdminSession(HttpExchange exchange) throws IOException, SQLException {
        return authenticate(exchange, true, true);
    }

    public AuthContext requireAnyActiveSession(HttpExchange exchange) throws IOException, SQLException {
        return authenticate(exchange, false, false);
    }

    private AuthContext authenticate(HttpExchange exchange, boolean enforceMfa, boolean requireAdmin)
            throws IOException, SQLException {
        String token = HttpUtil.extractBearerToken(exchange);
        if (token == null) {
            HttpUtil.sendError(exchange, 401, "Authentication required.");
            return null;
        }

        Optional<UserSession> sessionOpt = sessionDao.findByToken(token);
        if (sessionOpt.isEmpty()) {
            HttpUtil.sendError(exchange, 401, "You have been signed out by the user");
            return null;
        }

        UserSession session = sessionOpt.get();
        if (session.getExpiresAt() == null || session.getExpiresAt().getTime() <= System.currentTimeMillis()) {
            HttpUtil.sendError(exchange, 401, "Session expired. Please sign in again.");
            return null;
        }

        Optional<User> userOpt = userDao.findById(session.getUserId());
        if (userOpt.isEmpty() || !userOpt.get().isActive()) {
            HttpUtil.sendError(exchange, 401, "You have been signed out by the user");
            return null;
        }

        User user = userOpt.get();
        if (enforceMfa && user.isMfaConfigured() && !session.isMfaVerified()) {
            HttpUtil.sendError(exchange, 403, "Multifactor verification required for this session.");
            return null;
        }

        if (requireAdmin && !"ADMIN".equalsIgnoreCase(user.getRole())) {
            HttpUtil.sendError(exchange, 403, "Administrator privileges required.");
            return null;
        }

        return new AuthContext(user, session);
    }
}
