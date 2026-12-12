package com.sentinelauth.dao;

import com.sentinelauth.config.DatabaseConnection;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.Optional;

public class AppSettingsDao {
    private static final String ADMIN_PASSCODE_KEY = "admin_signup_passcode_hash";
    private final DatabaseConnection db;

    public AppSettingsDao(DatabaseConnection db) {
        this.db = db;
    }

    private void ensureTable(Connection conn) throws SQLException {
        String ddl = "CREATE TABLE IF NOT EXISTS app_settings (" +
                "setting_key VARCHAR(64) PRIMARY KEY, " +
                "setting_value VARCHAR(255) NOT NULL, " +
                "updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP" +
                ") ENGINE=InnoDB";
        try (Statement st = conn.createStatement()) {
            st.execute(ddl);
        }
    }

    public Optional<String> getAdminPasscodeHash() throws SQLException {
        String sql = "SELECT setting_value FROM app_settings WHERE setting_key = ? LIMIT 1";
        try (Connection conn = db.getConnection()) {
            ensureTable(conn);
            try (PreparedStatement ps = conn.prepareStatement(sql)) {
                ps.setString(1, ADMIN_PASSCODE_KEY);
                try (ResultSet rs = ps.executeQuery()) {
                    if (rs.next()) {
                        String val = rs.getString("setting_value");
                        return (val != null && !val.isBlank()) ? Optional.of(val) : Optional.empty();
                    }
                    return Optional.empty();
                }
            }
        }
    }

    public boolean saveAdminPasscodeHashIfUnset(String hash) throws SQLException {
        String sql = "INSERT IGNORE INTO app_settings (setting_key, setting_value) VALUES (?, ?)";
        try (Connection conn = db.getConnection()) {
            ensureTable(conn);
            try (PreparedStatement ps = conn.prepareStatement(sql)) {
                ps.setString(1, ADMIN_PASSCODE_KEY);
                ps.setString(2, hash);
                return ps.executeUpdate() > 0;
            }
        }
    }
}
