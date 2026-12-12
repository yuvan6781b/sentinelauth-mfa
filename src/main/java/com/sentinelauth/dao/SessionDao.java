package com.sentinelauth.dao;

import com.sentinelauth.config.DatabaseConnection;
import com.sentinelauth.model.UserSession;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Calendar;
import java.util.List;
import java.util.Optional;
import java.util.TimeZone;

public class SessionDao {
    private static final TimeZone UTC_TZ = TimeZone.getTimeZone("UTC");
    private final DatabaseConnection db;

    public SessionDao(DatabaseConnection db) {
        this.db = db;
    }

    public void createSession(String token, long userId, String ipAddress, String userAgent,
                              boolean mfaVerified, Timestamp expiresAt) throws SQLException {
        String sql = "INSERT INTO user_sessions (session_token, user_id, ip_address, user_agent, is_mfa_verified, expires_at) " +
                "VALUES (?, ?, ?, ?, ?, ?)";
        Calendar utcCal = Calendar.getInstance(UTC_TZ);
        try (Connection conn = db.getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, token);
            ps.setLong(2, userId);
            ps.setString(3, ipAddress);
            ps.setString(4, userAgent);
            ps.setBoolean(5, mfaVerified);
            ps.setTimestamp(6, expiresAt, utcCal);
            ps.executeUpdate();
        }
    }

    public Optional<UserSession> findByToken(String token) throws SQLException {
        String sql = "SELECT session_token, user_id, ip_address, user_agent, is_mfa_verified, expires_at, created_at " +
                "FROM user_sessions WHERE session_token = ? LIMIT 1";
        Calendar utcCal = Calendar.getInstance(UTC_TZ);
        try (Connection conn = db.getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, token);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next() ? Optional.of(mapRow(rs, utcCal)) : Optional.empty();
            }
        }
    }

    public Optional<UserSession> findActiveByToken(String token) throws SQLException {
        String sql = "SELECT session_token, user_id, ip_address, user_agent, is_mfa_verified, expires_at, created_at " +
                "FROM user_sessions WHERE session_token = ? AND expires_at > ? LIMIT 1";
        Calendar utcCal = Calendar.getInstance(UTC_TZ);
        try (Connection conn = db.getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, token);
            ps.setTimestamp(2, Timestamp.from(Instant.now()), utcCal);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next() ? Optional.of(mapRow(rs, utcCal)) : Optional.empty();
            }
        }
    }

    public void markMfaVerified(String sessionToken) throws SQLException {
        String sql = "UPDATE user_sessions SET is_mfa_verified = TRUE WHERE session_token = ?";
        try (Connection conn = db.getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, sessionToken);
            ps.executeUpdate();
        }
    }

    public List<UserSession> findByUserId(long userId) throws SQLException {
        String sql = "SELECT session_token, user_id, ip_address, user_agent, is_mfa_verified, expires_at, created_at " +
                "FROM user_sessions WHERE user_id = ? ORDER BY created_at DESC LIMIT 30";
        Calendar utcCal = Calendar.getInstance(UTC_TZ);
        List<UserSession> sessions = new ArrayList<>();
        try (Connection conn = db.getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setLong(1, userId);
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    sessions.add(mapRow(rs, utcCal));
                }
            }
        }
        return sessions;
    }

    public boolean revokeSession(String sessionToken, long userId) throws SQLException {
        String sql = "DELETE FROM user_sessions WHERE session_token = ? AND user_id = ?";
        try (Connection conn = db.getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, sessionToken);
            ps.setLong(2, userId);
            return ps.executeUpdate() > 0;
        }
    }

    public int revokeOtherSessions(long userId, String currentSessionToken) throws SQLException {
        String sql = "DELETE FROM user_sessions WHERE user_id = ? AND session_token <> ?";
        try (Connection conn = db.getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setLong(1, userId);
            ps.setString(2, currentSessionToken);
            return ps.executeUpdate();
        }
    }

    private static UserSession mapRow(ResultSet rs, Calendar utcCal) throws SQLException {
        UserSession s = new UserSession();
        s.setSessionToken(rs.getString("session_token"));
        s.setUserId(rs.getLong("user_id"));
        s.setIpAddress(rs.getString("ip_address"));
        s.setUserAgent(rs.getString("user_agent"));
        s.setMfaVerified(rs.getBoolean("is_mfa_verified"));
        s.setExpiresAt(rs.getTimestamp("expires_at", utcCal));
        s.setCreatedAt(rs.getTimestamp("created_at", utcCal));
        return s;
    }
}
