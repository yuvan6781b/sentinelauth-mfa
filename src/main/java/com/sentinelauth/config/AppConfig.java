package com.sentinelauth.config;

import java.io.IOException;
import java.io.InputStream;
import java.util.Properties;

public class AppConfig {
    private final String serverHost;
    private final int serverPort;
    private final String dbUrl;
    private final String dbUsername;
    private final String dbPassword;
    private final String smtpHost;
    private final int smtpPort;
    private final String smtpUsername;
    private final String smtpPassword;
    private final String smtpFrom;
    private final boolean smtpTls;
    private final int bcryptCost;
    private final int maxFailedAttempts;
    private final int lockoutMinutes;
    private final int otpExpiryMinutes;
    private final int sessionHours;

    public AppConfig() {
        Properties props = new Properties();
        try (InputStream in = AppConfig.class.getClassLoader().getResourceAsStream("application.properties")) {
            if (in != null) {
                props.load(in);
            }
        } catch (IOException e) {
            throw new IllegalStateException("Failed to load application.properties", e);
        }

        this.serverHost = getEnvOrProp("SERVER_HOST", props, "server.host", "0.0.0.0");
        this.serverPort = Integer.parseInt(getEnvOrProp("PORT", props, "server.port", "8080"));
        this.dbUrl = getEnvOrProp("DB_URL", props, "db.url",
                "jdbc:mysql://localhost:3306/mfa_auth_db?useSSL=false&allowPublicKeyRetrieval=true&serverTimezone=UTC");
        this.dbUsername = getEnvOrProp("DB_USER", props, "db.username", "root");
        this.dbPassword = getEnvOrProp("DB_PASSWORD", props, "db.password", "");
        this.smtpHost = getEnvOrProp("SMTP_HOST", props, "smtp.host", "");
        this.smtpPort = Integer.parseInt(getEnvOrProp("SMTP_PORT", props, "smtp.port", "587"));
        this.smtpUsername = getEnvOrProp("SMTP_USER", props, "smtp.username", "");
        this.smtpPassword = getEnvOrProp("SMTP_PASSWORD", props, "smtp.password", "");
        this.smtpFrom = getEnvOrProp("SMTP_FROM", props, "smtp.from", "no-reply@sentinelauth.local");
        this.smtpTls = Boolean.parseBoolean(getEnvOrProp("SMTP_TLS", props, "smtp.tls", "true"));
        this.bcryptCost = Integer.parseInt(props.getProperty("security.bcrypt.cost", "12"));
        this.maxFailedAttempts = Integer.parseInt(props.getProperty("security.lockout.max_attempts", "5"));
        this.lockoutMinutes = Integer.parseInt(props.getProperty("security.lockout.minutes", "15"));
        this.otpExpiryMinutes = Integer.parseInt(props.getProperty("security.otp.expiry_minutes", "3"));
        this.sessionHours = Integer.parseInt(props.getProperty("security.session.hours", "8"));
    }

    private static String getEnvOrProp(String envKey, Properties props, String propKey, String fallback) {
        String envVal = System.getenv(envKey);
        if (envVal != null && !envVal.isBlank()) {
            return envVal.trim();
        }
        String propVal = props.getProperty(propKey);
        return propVal != null ? propVal.trim() : fallback;
    }

    public String getServerHost() { return serverHost; }
    public int getServerPort() { return serverPort; }
    public String getDbUrl() { return dbUrl; }
    public String getDbUsername() { return dbUsername; }
    public String getDbPassword() { return dbPassword; }
    public String getSmtpHost() { return smtpHost; }
    public int getSmtpPort() { return smtpPort; }
    public String getSmtpUsername() { return smtpUsername; }
    public String getSmtpPassword() { return smtpPassword; }
    public String getSmtpFrom() { return smtpFrom; }
    public boolean isSmtpTls() { return smtpTls; }
    public int getBcryptCost() { return bcryptCost; }
    public int getMaxFailedAttempts() { return maxFailedAttempts; }
    public int getLockoutMinutes() { return lockoutMinutes; }
    public int getOtpExpiryMinutes() { return otpExpiryMinutes; }
    public int getSessionHours() { return sessionHours; }
}
