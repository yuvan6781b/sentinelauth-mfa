package com.sentinelauth.dao;

import com.sentinelauth.config.DatabaseConnection;
import com.sentinelauth.model.BackupCode;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;

public class BackupCodeDao {
    private final DatabaseConnection db;

    public BackupCodeDao(DatabaseConnection db) {
        this.db = db;
    }

    public void replaceUserCodes(long userId, List<String> codeHashes) throws SQLException {
        String deleteSql = "DELETE FROM backup_codes WHERE user_id = ?";
        String insertSql = "INSERT INTO backup_codes (user_id, code_hash, is_used) VALUES (?, ?, FALSE)";

        try (Connection conn = db.getConnection()) {
            conn.setAutoCommit(false);
            try {
                try (PreparedStatement delPs = conn.prepareStatement(deleteSql)) {
                    delPs.setLong(1, userId);
                    delPs.executeUpdate();
                }
                try (PreparedStatement insPs = conn.prepareStatement(insertSql)) {
                    for (String hash : codeHashes) {
                        insPs.setLong(1, userId);
                        insPs.setString(2, hash);
                        insPs.addBatch();
                    }
                    insPs.executeBatch();
                }
                conn.commit();
            } catch (SQLException e) {
                conn.rollback();
                throw e;
            } finally {
                conn.setAutoCommit(true);
            }
        }
    }

    public List<BackupCode> findUnusedByUser(long userId) throws SQLException {
        String sql = "SELECT id, user_id, code_hash, is_used FROM backup_codes WHERE user_id = ? AND is_used = FALSE";
        List<BackupCode> list = new ArrayList<>();
        try (Connection conn = db.getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setLong(1, userId);
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    BackupCode bc = new BackupCode();
                    bc.setId(rs.getLong("id"));
                    bc.setUserId(rs.getLong("user_id"));
                    bc.setCodeHash(rs.getString("code_hash"));
                    bc.setUsed(rs.getBoolean("is_used"));
                    list.add(bc);
                }
            }
        }
        return list;
    }

    public int countUnused(long userId) throws SQLException {
        String sql = "SELECT COUNT(*) AS cnt FROM backup_codes WHERE user_id = ? AND is_used = FALSE";
        try (Connection conn = db.getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setLong(1, userId);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next() ? rs.getInt("cnt") : 0;
            }
        }
    }

    public void markUsed(long codeId) throws SQLException {
        String sql = "UPDATE backup_codes SET is_used = TRUE WHERE id = ?";
        try (Connection conn = db.getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setLong(1, codeId);
            ps.executeUpdate();
        }
    }
}
