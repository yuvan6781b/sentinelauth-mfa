package com.sentinelauth.dao;

import com.sentinelauth.config.DatabaseConnection;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.sql.Timestamp;
import java.util.LinkedHashMap;
import java.util.Map;

public class VaultDao {
    private final DatabaseConnection db;

    public VaultDao(DatabaseConnection db) {
        this.db = db;
    }

    private void ensureTable(Connection conn) throws SQLException {
        String ddl = "CREATE TABLE IF NOT EXISTS vault_profiles (" +
                "user_id BIGINT PRIMARY KEY, " +
                "display_name VARCHAR(80) NOT NULL, " +
                "vault_title VARCHAR(64) NOT NULL DEFAULT 'Vault Member', " +
                "bio VARCHAR(255) NOT NULL DEFAULT 'Protected by SentinelAuth multifactor authentication.', " +
                "points INT NOT NULL DEFAULT 100, " +
                "high_score INT NOT NULL DEFAULT 0, " +
                "games_played INT NOT NULL DEFAULT 0, " +
                "last_played_at TIMESTAMP NULL, " +
                "updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP, " +
                "CONSTRAINT fk_vault_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE" +
                ") ENGINE=InnoDB";
        try (Statement st = conn.createStatement()) {
            st.execute(ddl);
        }
    }

    public Map<String, Object> getOrCreateVault(long userId, String username, String role) throws SQLException {
        try (Connection conn = db.getConnection()) {
            ensureTable(conn);
            Map<String, Object> existing = findVault(conn, userId);
            if (existing != null) {
                return existing;
            }

            String defaultTitle = "ADMIN".equalsIgnoreCase(role) ? "Vault Commander" : "Vault Member";
            String defaultBio = "Protected by SentinelAuth multifactor authentication.";
            String insertSql = "INSERT IGNORE INTO vault_profiles (user_id, display_name, vault_title, bio, points, high_score, games_played) " +
                    "VALUES (?, ?, ?, ?, 100, 0, 0)";
            try (PreparedStatement ps = conn.prepareStatement(insertSql)) {
                ps.setLong(1, userId);
                ps.setString(2, username);
                ps.setString(3, defaultTitle);
                ps.setString(4, defaultBio);
                ps.executeUpdate();
            }
            Map<String, Object> created = findVault(conn, userId);
            return created != null ? created : defaultMap(username, defaultTitle, defaultBio);
        }
    }

    public Map<String, Object> updateProfile(long userId, String displayName, String vaultTitle, String bio, String role)
            throws SQLException {
        getOrCreateVault(userId, displayName, role);
        String sql = "UPDATE vault_profiles SET display_name = ?, vault_title = ?, bio = ? WHERE user_id = ?";
        try (Connection conn = db.getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, displayName);
            ps.setString(2, vaultTitle);
            ps.setString(3, bio);
            ps.setLong(4, userId);
            ps.executeUpdate();
            return findVault(conn, userId);
        }
    }

    public Map<String, Object> recordGameScore(long userId, String username, String role, int score) throws SQLException {
        getOrCreateVault(userId, username, role);
        String sql = "UPDATE vault_profiles SET points = points + ?, high_score = GREATEST(high_score, ?), " +
                "games_played = games_played + 1, last_played_at = UTC_TIMESTAMP() WHERE user_id = ?";
        try (Connection conn = db.getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setInt(1, score);
            ps.setInt(2, score);
            ps.setLong(3, userId);
            ps.executeUpdate();
            return findVault(conn, userId);
        }
    }

    private Map<String, Object> findVault(Connection conn, long userId) throws SQLException {
        String sql = "SELECT display_name, vault_title, bio, points, high_score, games_played, last_played_at " +
                "FROM vault_profiles WHERE user_id = ? LIMIT 1";
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setLong(1, userId);
            try (ResultSet rs = ps.executeQuery()) {
                if (!rs.next()) {
                    return null;
                }
                Map<String, Object> map = new LinkedHashMap<>();
                map.put("displayName", rs.getString("display_name"));
                map.put("vaultTitle", rs.getString("vault_title"));
                map.put("bio", rs.getString("bio"));
                map.put("points", rs.getInt("points"));
                map.put("highScore", rs.getInt("high_score"));
                map.put("gamesPlayed", rs.getInt("games_played"));
                Timestamp lastPlayed = rs.getTimestamp("last_played_at");
                map.put("lastPlayedAt", lastPlayed != null ? lastPlayed.getTime() : null);
                return map;
            }
        }
    }

    private static Map<String, Object> defaultMap(String displayName, String title, String bio) {
        Map<String, Object> map = new LinkedHashMap<>();
        map.put("displayName", displayName);
        map.put("vaultTitle", title);
        map.put("bio", bio);
        map.put("points", 100);
        map.put("highScore", 0);
        map.put("gamesPlayed", 0);
        map.put("lastPlayedAt", null);
        return map;
    }
}
