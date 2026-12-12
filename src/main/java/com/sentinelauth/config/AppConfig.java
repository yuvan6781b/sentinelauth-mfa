package com.sentinelauth.config;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Properties;

public class AppConfig {
    private final String serverHost;
    private final int serverPort;
    private final String dbUrl;
    private final String dbUsername;
    private String dbPassword;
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
    private final String adminSignupPasscode;

    public AppConfig() {
        Properties props = new Properties();
        try (InputStream in = AppConfig.class.getClassLoader().getResourceAsStream("application.properties")) {
            if (in != null) {
                props.load(in);
            }
        } catch (IOException e) {
            throw new IllegalStateException("Failed to load application.properties", e);
        }

        Map<String, String> dotEnv = loadDotEnv();

        this.serverHost = getEnvOrProp("SERVER_HOST", dotEnv, props, "server.host", "0.0.0.0");
        this.serverPort = Integer.parseInt(getEnvOrProp("PORT", dotEnv, props, "server.port", "8080"));
        this.dbUrl = getEnvOrProp("DB_URL", dotEnv, props, "db.url",
                "jdbc:mysql://localhost:3306/mfa_auth_db?createDatabaseIfNotExist=true&useSSL=false&allowPublicKeyRetrieval=true&serverTimezone=UTC");
        this.dbUsername = getEnvOrProp("DB_USER", dotEnv, props, "db.username", "root");
        this.dbPassword = getEnvOrProp("DB_PASSWORD", dotEnv, props, "db.password", "");
        this.smtpHost = getEnvOrProp("SMTP_HOST", dotEnv, props, "smtp.host", "");
        this.smtpPort = Integer.parseInt(getEnvOrProp("SMTP_PORT", dotEnv, props, "smtp.port", "587"));
        this.smtpUsername = getEnvOrProp("SMTP_USER", dotEnv, props, "smtp.username", "");
        this.smtpPassword = getEnvOrProp("SMTP_PASSWORD", dotEnv, props, "smtp.password", "");
        this.smtpFrom = getEnvOrProp("SMTP_FROM", dotEnv, props, "smtp.from", "no-reply@sentinelauth.local");
        this.smtpTls = Boolean.parseBoolean(getEnvOrProp("SMTP_TLS", dotEnv, props, "smtp.tls", "true"));
        this.bcryptCost = Integer.parseInt(props.getProperty("security.bcrypt.cost", "12"));
        this.maxFailedAttempts = Integer.parseInt(props.getProperty("security.lockout.max_attempts", "5"));
        this.lockoutMinutes = Integer.parseInt(props.getProperty("security.lockout.minutes", "15"));
        this.otpExpiryMinutes = Integer.parseInt(props.getProperty("security.otp.expiry_minutes", "3"));
        this.sessionHours = Integer.parseInt(props.getProperty("security.session.hours", "8"));
        this.adminSignupPasscode = getEnvOrProp("ADMIN_SIGNUP_PASSCODE", dotEnv, props, "security.admin.passcode", "");
    }

    private static Map<String, String> loadDotEnv() {
        Map<String, String> map = new HashMap<>();
        Path envPath = Path.of(".env");
        if (!Files.isRegularFile(envPath)) {
            return map;
        }
        try {
            List<String> lines = Files.readAllLines(envPath, StandardCharsets.UTF_8);
            for (String rawLine : lines) {
                String line = rawLine.trim();
                if (line.isEmpty() || line.startsWith("#")) continue;
                int eq = line.indexOf('=');
                if (eq <= 0) continue;
                String key = line.substring(0, eq).trim();
                String val = line.substring(eq + 1).trim();
                if ((val.startsWith("\"") && val.endsWith("\"")) || (val.startsWith("'") && val.endsWith("'"))) {
                    val = val.substring(1, val.length() - 1);
                }
                if (!val.isEmpty()) {
                    map.put(key, val);
                }
            }
        } catch (IOException ignored) {
            // Ignore unreadable .env file
        }
        return map;
    }

    private static String getEnvOrProp(String envKey, Map<String, String> dotEnv,
                                       Properties props, String propKey, String fallback) {
        String envVal = System.getenv(envKey);
        if (envVal != null && !envVal.isBlank()) {
            return envVal.trim();
        }
        String dotEnvVal = dotEnv.get(envKey);
        if (dotEnvVal != null && !dotEnvVal.isBlank()) {
            return dotEnvVal.trim();
        }
        String propVal = props.getProperty(propKey);
        return (propVal != null && !propVal.isBlank()) ? propVal.trim() : fallback;
    }

    public String getServerHost() { return serverHost; }
    public int getServerPort() { return serverPort; }
    public String getDbUrl() { return dbUrl; }
    public String getDbUsername() { return dbUsername; }
    public String getDbPassword() { return dbPassword; }
    public void setDbPassword(String dbPassword) { this.dbPassword = dbPassword != null ? dbPassword : ""; }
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
    public String getAdminSignupPasscode() { return adminSignupPasscode; }
}
