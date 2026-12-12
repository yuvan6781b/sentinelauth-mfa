package com.sentinelauth.dao;

import com.sentinelauth.config.DatabaseConnection;
import com.sentinelauth.model.User;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.sql.Timestamp;
import java.util.ArrayList;
import java.util.Calendar;
import java.util.List;
import java.util.Optional;
import java.util.TimeZone;

public class UserDao {
    private static final TimeZone UTC_TZ = TimeZone.getTimeZone("UTC");
    private final DatabaseConnection db;

    public UserDao(DatabaseConnection db) {
        this.db = db;
    }

    public Optional<User> findByEmail(String email) throws SQLException {
        String sql = "SELECT id, username, email, password_hash, role, totp_secret, totp_enabled, " +
                "email_otp_enabled, failed_attempts, locked_until, is_active, created_at, updated_at " +
                "FROM users WHERE email = ? LIMIT 1";
        try (Connection conn = db.getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, email);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next() ? Optional.of(mapRow(rs)) : Optional.empty();
            }
        }
    }

    public Optional<User> findByUsername(String username) throws SQLException {
        String sql = "SELECT id, username, email, password_hash, role, totp_secret, totp_enabled, " +
                "email_otp_enabled, failed_attempts, locked_until, is_active, created_at, updated_at " +
                "FROM users WHERE username = ? LIMIT 1";
        try (Connection conn = db.getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, username);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next() ? Optional.of(mapRow(rs)) : Optional.empty();
            }
        }
    }

    public Optional<User> findById(long id) throws SQLException {
        String sql = "SELECT id, username, email, password_hash, role, totp_secret, totp_enabled, " +
                "email_otp_enabled, failed_attempts, locked_until, is_active, created_at, updated_at " +
                "FROM users WHERE id = ? LIMIT 1";
        try (Connection conn = db.getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setLong(1, id);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next() ? Optional.of(mapRow(rs)) : Optional.empty();
            }
        }
    }

    public long createUser(String username, String email, String passwordHash, String role) throws SQLException {
        String sql = "INSERT INTO users (username, email, password_hash, role, is_active) VALUES (?, ?, ?, ?, TRUE)";
        try (Connection conn = db.getConnection();
             PreparedStatement ps = conn.prepareStatement(sql, Statement.RETURN_GENERATED_KEYS)) {
            ps.setString(1, username);
            ps.setString(2, email);
            ps.setString(3, passwordHash);
            ps.setString(4, "ADMIN".equalsIgnoreCase(role) ? "ADMIN" : "USER");
            ps.executeUpdate();
            try (ResultSet keys = ps.getGeneratedKeys()) {
                if (keys.next()) {
                    return keys.getLong(1);
                }
                throw new SQLException("Creating user failed, no generated ID obtained.");
            }
        }
    }

    public void recordFailedAttempt(long userId, int newFailedCount, Timestamp lockedUntil) throws SQLException {
        String sql = "UPDATE users SET failed_attempts = ?, locked_until = ? WHERE id = ?";
        try (Connection conn = db.getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setInt(1, newFailedCount);
            if (lockedUntil != null) {
                ps.setTimestamp(2, lockedUntil, Calendar.getInstance(UTC_TZ));
            } else {
                ps.setNull(2, java.sql.Types.TIMESTAMP);
            }
            ps.setLong(3, userId);
            ps.executeUpdate();
        }
    }

    public void resetLockout(long userId) throws SQLException {
        String sql = "UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = ?";
        try (Connection conn = db.getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setLong(1, userId);
            ps.executeUpdate();
        }
    }

    public void updatePassword(long userId, String newPasswordHash) throws SQLException {
        String sql = "UPDATE users SET password_hash = ? WHERE id = ?";
        try (Connection conn = db.getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, newPasswordHash);
            ps.setLong(2, userId);
            ps.executeUpdate();
        }
    }

    public void savePendingOrActiveTotp(long userId, String secret, boolean enabled) throws SQLException {
        String sql = "UPDATE users SET totp_secret = ?, totp_enabled = ? WHERE id = ?";
        try (Connection conn = db.getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            if (secret != null) {
                ps.setString(1, secret);
            } else {
                ps.setNull(1, java.sql.Types.VARCHAR);
            }
            ps.setBoolean(2, enabled);
            ps.setLong(3, userId);
            ps.executeUpdate();
        }
    }

    public void setEmailOtpEnabled(long userId, boolean enabled) throws SQLException {
        String sql = "UPDATE users SET email_otp_enabled = ? WHERE id = ?";
        try (Connection conn = db.getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setBoolean(1, enabled);
            ps.setLong(2, userId);
            ps.executeUpdate();
        }
    }

    public List<User> listAllUsers() throws SQLException {
        String sql = "SELECT id, username, email, password_hash, role, totp_secret, totp_enabled, " +
                "email_otp_enabled, failed_attempts, locked_until, is_active, created_at, updated_at " +
                "FROM users ORDER BY created_at DESC LIMIT 200";
        List<User> result = new ArrayList<>();
        try (Connection conn = db.getConnection();
             PreparedStatement ps = conn.prepareStatement(sql);
             ResultSet rs = ps.executeQuery()) {
            while (rs.next()) {
                result.add(mapRow(rs));
            }
        }
        return result;
    }

    private static User mapRow(ResultSet rs) throws SQLException {
        User u = new User();
        u.setId(rs.getLong("id"));
        u.setUsername(rs.getString("username"));
        u.setEmail(rs.getString("email"));
        u.setPasswordHash(rs.getString("password_hash"));
        u.setRole(rs.getString("role"));
        u.setTotpSecret(rs.getString("totp_secret"));
        u.setTotpEnabled(rs.getBoolean("totp_enabled"));
        u.setEmailOtpEnabled(rs.getBoolean("email_otp_enabled"));
        Calendar utcCal = Calendar.getInstance(UTC_TZ);
        u.setFailedAttempts(rs.getInt("failed_attempts"));
        u.setLockedUntil(rs.getTimestamp("locked_until", utcCal));
        u.setActive(rs.getBoolean("is_active"));
        u.setCreatedAt(rs.getTimestamp("created_at", utcCal));
        u.setUpdatedAt(rs.getTimestamp("updated_at", utcCal));
        return u;
    }
}
