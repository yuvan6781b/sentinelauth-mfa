package com.sentinelauth.dao;

import com.sentinelauth.config.DatabaseConnection;
import com.sentinelauth.model.AuditLog;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Types;
import java.util.ArrayList;
import java.util.List;

public class AuditLogDao {
    private final DatabaseConnection db;

    public AuditLogDao(DatabaseConnection db) {
        this.db = db;
    }

    public void log(Long userId, String action, String status, String ipAddress, String details) throws SQLException {
        String sql = "INSERT INTO audit_logs (user_id, action, status, ip_address, details) VALUES (?, ?, ?, ?, ?)";
        try (Connection conn = db.getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            if (userId != null) {
                ps.setLong(1, userId);
            } else {
                ps.setNull(1, Types.BIGINT);
            }
            ps.setString(2, action);
            ps.setString(3, status);
            ps.setString(4, ipAddress);
            ps.setString(5, details != null && details.length() > 500 ? details.substring(0, 500) : details);
            ps.executeUpdate();
        }
    }

    public List<AuditLog> findRecentAll(int limit) throws SQLException {
        String sql = "SELECT a.id, a.user_id, COALESCE(u.email, 'system') AS email, a.action, a.status, " +
                "a.ip_address, a.details, a.created_at " +
                "FROM audit_logs a LEFT JOIN users u ON a.user_id = u.id " +
                "ORDER BY a.created_at DESC LIMIT ?";
        List<AuditLog> logs = new ArrayList<>();
        try (Connection conn = db.getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setInt(1, Math.min(500, Math.max(1, limit)));
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    logs.add(mapRow(rs));
                }
            }
        }
        return logs;
    }

    public List<AuditLog> findRecentByUser(long userId, int limit) throws SQLException {
        String sql = "SELECT a.id, a.user_id, COALESCE(u.email, 'unknown') AS email, a.action, a.status, " +
                "a.ip_address, a.details, a.created_at " +
                "FROM audit_logs a LEFT JOIN users u ON a.user_id = u.id " +
                "WHERE a.user_id = ? ORDER BY a.created_at DESC LIMIT ?";
        List<AuditLog> logs = new ArrayList<>();
        try (Connection conn = db.getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setLong(1, userId);
            ps.setInt(2, Math.min(250, Math.max(1, limit)));
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    logs.add(mapRow(rs));
                }
            }
        }
        return logs;
    }

    private static AuditLog mapRow(ResultSet rs) throws SQLException {
        AuditLog log = new AuditLog();
        log.setId(rs.getLong("id"));
        long uid = rs.getLong("user_id");
        log.setUserId(rs.wasNull() ? null : uid);
        log.setEmail(rs.getString("email"));
        log.setAction(rs.getString("action"));
        log.setStatus(rs.getString("status"));
        log.setIpAddress(rs.getString("ip_address"));
        log.setDetails(rs.getString("details"));
        log.setCreatedAt(rs.getTimestamp("created_at"));
        return log;
    }
}
