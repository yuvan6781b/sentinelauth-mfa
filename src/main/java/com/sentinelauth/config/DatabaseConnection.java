package com.sentinelauth.config;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.sql.Statement;

public class DatabaseConnection {
    private final AppConfig config;

    public DatabaseConnection(AppConfig config) {
        this.config = config;
        try {
            Class.forName("com.mysql.cj.jdbc.Driver");
        } catch (ClassNotFoundException e) {
            throw new IllegalStateException("MySQL JDBC driver not found on classpath", e);
        }
    }

    public Connection getConnection() throws SQLException {
        return DriverManager.getConnection(
                config.getDbUrl(),
                config.getDbUsername(),
                config.getDbPassword()
        );
    }

    public void initializeSchema() throws SQLException {
        String[] ddlStatements = new String[] {
                "CREATE TABLE IF NOT EXISTS users (" +
                        "id BIGINT AUTO_INCREMENT PRIMARY KEY, " +
                        "username VARCHAR(64) NOT NULL, " +
                        "email VARCHAR(255) NOT NULL UNIQUE, " +
                        "password_hash VARCHAR(255) NOT NULL, " +
                        "role ENUM('USER', 'ADMIN') NOT NULL DEFAULT 'USER', " +
                        "totp_secret VARCHAR(128) NULL, " +
                        "totp_enabled BOOLEAN NOT NULL DEFAULT FALSE, " +
                        "email_otp_enabled BOOLEAN NOT NULL DEFAULT FALSE, " +
                        "failed_attempts INT NOT NULL DEFAULT 0, " +
                        "locked_until TIMESTAMP NULL, " +
                        "is_active BOOLEAN NOT NULL DEFAULT TRUE, " +
                        "created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, " +
                        "updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP, " +
                        "INDEX idx_users_email (email), " +
                        "INDEX idx_users_locked_until (locked_until)" +
                        ") ENGINE=InnoDB",
                "CREATE TABLE IF NOT EXISTS otp_challenges (" +
                        "id BIGINT AUTO_INCREMENT PRIMARY KEY, " +
                        "user_id BIGINT NOT NULL, " +
                        "otp_code VARCHAR(128) NOT NULL, " +
                        "expires_at TIMESTAMP NOT NULL, " +
                        "is_used BOOLEAN NOT NULL DEFAULT FALSE, " +
                        "created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, " +
                        "CONSTRAINT fk_otp_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE, " +
                        "INDEX idx_otp_user_expires (user_id, expires_at, is_used)" +
                        ") ENGINE=InnoDB",
                "CREATE TABLE IF NOT EXISTS backup_codes (" +
                        "id BIGINT AUTO_INCREMENT PRIMARY KEY, " +
                        "user_id BIGINT NOT NULL, " +
                        "code_hash VARCHAR(255) NOT NULL, " +
                        "is_used BOOLEAN NOT NULL DEFAULT FALSE, " +
                        "CONSTRAINT fk_backup_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE, " +
                        "INDEX idx_backup_user_unused (user_id, is_used)" +
                        ") ENGINE=InnoDB",
                "CREATE TABLE IF NOT EXISTS user_sessions (" +
                        "session_token VARCHAR(128) PRIMARY KEY, " +
                        "user_id BIGINT NOT NULL, " +
                        "ip_address VARCHAR(64) NOT NULL, " +
                        "user_agent VARCHAR(512) NOT NULL, " +
                        "is_mfa_verified BOOLEAN NOT NULL DEFAULT FALSE, " +
                        "expires_at TIMESTAMP NOT NULL, " +
                        "created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, " +
                        "CONSTRAINT fk_session_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE, " +
                        "INDEX idx_sessions_user_expires (user_id, expires_at)" +
                        ") ENGINE=InnoDB",
                "CREATE TABLE IF NOT EXISTS audit_logs (" +
                        "id BIGINT AUTO_INCREMENT PRIMARY KEY, " +
                        "user_id BIGINT NULL, " +
                        "action VARCHAR(64) NOT NULL, " +
                        "status ENUM('SUCCESS', 'FAILED', 'BLOCKED') NOT NULL, " +
                        "ip_address VARCHAR(64) NOT NULL, " +
                        "details VARCHAR(512) NOT NULL, " +
                        "created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, " +
                        "CONSTRAINT fk_audit_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL, " +
                        "INDEX idx_audit_user_created (user_id, created_at), " +
                        "INDEX idx_audit_status_created (status, created_at)" +
                        ") ENGINE=InnoDB",
                "CREATE TABLE IF NOT EXISTS vault_profiles (" +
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
                        ") ENGINE=InnoDB",
                "CREATE TABLE IF NOT EXISTS app_settings (" +
                        "setting_key VARCHAR(64) PRIMARY KEY, " +
                        "setting_value VARCHAR(255) NOT NULL, " +
                        "updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP" +
                        ") ENGINE=InnoDB"
        };

        try (Connection conn = getConnection(); Statement st = conn.createStatement()) {
            for (String ddl : ddlStatements) {
                st.execute(ddl);
            }
            dropUsernameUniqueIndexIfPresent(conn);
        }
    }

    private void dropUsernameUniqueIndexIfPresent(Connection conn) {
        String findIndexSql = "SELECT DISTINCT INDEX_NAME FROM information_schema.STATISTICS " +
                "WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'users' " +
                "AND COLUMN_NAME = 'username' AND NON_UNIQUE = 0 AND INDEX_NAME <> 'PRIMARY'";
        try (java.sql.PreparedStatement ps = conn.prepareStatement(findIndexSql);
             java.sql.ResultSet rs = ps.executeQuery()) {
            while (rs.next()) {
                String indexName = rs.getString("INDEX_NAME");
                if (indexName != null && indexName.matches("[A-Za-z0-9_]+")) {
                    try (Statement dropSt = conn.createStatement()) {
                        dropSt.execute("ALTER TABLE users DROP INDEX `" + indexName + "`");
                    }
                }
            }
        } catch (SQLException ignored) {
            // Keep running if MySQL user lacks metadata or ALTER privileges
        }
    }
}
