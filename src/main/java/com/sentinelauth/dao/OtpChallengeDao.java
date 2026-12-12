package com.sentinelauth.dao;

import com.sentinelauth.config.DatabaseConnection;
import com.sentinelauth.model.OtpChallenge;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.util.Optional;

public class OtpChallengeDao {
    private final DatabaseConnection db;

    public OtpChallengeDao(DatabaseConnection db) {
        this.db = db;
    }

    public void createChallenge(long userId, String otpCodeHash, Timestamp expiresAt) throws SQLException {
        String invalidateOldSql = "UPDATE otp_challenges SET is_used = TRUE WHERE user_id = ? AND is_used = FALSE";
        String insertSql = "INSERT INTO otp_challenges (user_id, otp_code, expires_at, is_used) VALUES (?, ?, ?, FALSE)";

        try (Connection conn = db.getConnection()) {
            try (PreparedStatement invalidatePs = conn.prepareStatement(invalidateOldSql)) {
                invalidatePs.setLong(1, userId);
                invalidatePs.executeUpdate();
            }
            try (PreparedStatement insertPs = conn.prepareStatement(insertSql)) {
                insertPs.setLong(1, userId);
                insertPs.setString(2, otpCodeHash);
                insertPs.setTimestamp(3, expiresAt);
                insertPs.executeUpdate();
            }
        }
    }

    public Optional<OtpChallenge> findLatestActive(long userId) throws SQLException {
        String sql = "SELECT id, user_id, otp_code, expires_at, is_used, created_at " +
                "FROM otp_challenges WHERE user_id = ? AND is_used = FALSE AND expires_at > NOW() " +
                "ORDER BY created_at DESC LIMIT 1";
        try (Connection conn = db.getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setLong(1, userId);
            try (ResultSet rs = ps.executeQuery()) {
                if (!rs.next()) {
                    return Optional.empty();
                }
                OtpChallenge c = new OtpChallenge();
                c.setId(rs.getLong("id"));
                c.setUserId(rs.getLong("user_id"));
                c.setOtpCode(rs.getString("otp_code"));
                c.setExpiresAt(rs.getTimestamp("expires_at"));
                c.setUsed(rs.getBoolean("is_used"));
                c.setCreatedAt(rs.getTimestamp("created_at"));
                return Optional.of(c);
            }
        }
    }

    public void markUsed(long challengeId) throws SQLException {
        String sql = "UPDATE otp_challenges SET is_used = TRUE WHERE id = ?";
        try (Connection conn = db.getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setLong(1, challengeId);
            ps.executeUpdate();
        }
    }
}
