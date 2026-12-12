package com.sentinelauth;

import com.sentinelauth.config.AppConfig;
import com.sentinelauth.config.DatabaseConnection;
import com.sentinelauth.dao.AppSettingsDao;
import com.sentinelauth.dao.AuditLogDao;
import com.sentinelauth.dao.BackupCodeDao;
import com.sentinelauth.dao.OtpChallengeDao;
import com.sentinelauth.dao.SessionDao;
import com.sentinelauth.dao.UserDao;
import com.sentinelauth.dao.VaultDao;
import com.sentinelauth.handler.AuthHandler;
import com.sentinelauth.handler.MfaHandler;
import com.sentinelauth.handler.SessionAndAdminHandler;
import com.sentinelauth.handler.StaticHandler;
import com.sentinelauth.http.AuthMiddleware;
import com.sentinelauth.http.HttpUtil;
import com.sentinelauth.service.EmailService;
import com.sun.net.httpserver.HttpServer;

import java.io.Console;
import java.io.IOException;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.NetworkInterface;
import java.sql.SQLException;
import java.util.Enumeration;
import java.util.Map;
import java.util.concurrent.Executors;

public class App {
    public static void main(String[] args) throws IOException {
        AppConfig config = new AppConfig();
        DatabaseConnection db = new DatabaseConnection(config);

        if (!ensureDatabaseReady(config, db)) {
            System.exit(1);
            return;
        }

        UserDao userDao = new UserDao(db);
        SessionDao sessionDao = new SessionDao(db);
        OtpChallengeDao otpDao = new OtpChallengeDao(db);
        BackupCodeDao backupCodeDao = new BackupCodeDao(db);
        AuditLogDao auditLogDao = new AuditLogDao(db);
        AppSettingsDao appSettingsDao = new AppSettingsDao(db);
        VaultDao vaultDao = new VaultDao(db);
        EmailService emailService = new EmailService(config);
        AuthMiddleware authMiddleware = new AuthMiddleware(sessionDao, userDao);

        AuthHandler authHandler = new AuthHandler(
                config, userDao, sessionDao, otpDao, backupCodeDao, auditLogDao, appSettingsDao, emailService, authMiddleware);
        MfaHandler mfaHandler = new MfaHandler(
                userDao, sessionDao, backupCodeDao, auditLogDao, authMiddleware);
        SessionAndAdminHandler sessionAndAdminHandler = new SessionAndAdminHandler(
                config, userDao, sessionDao, auditLogDao, vaultDao, authMiddleware);
        StaticHandler staticHandler = new StaticHandler();

        InetSocketAddress bindAddr = new InetSocketAddress(config.getServerHost(), config.getServerPort());
        HttpServer server = HttpServer.create(bindAddr, 0);
        server.setExecutor(Executors.newFixedThreadPool(16));

        server.createContext("/api/health", exchange ->
                HttpUtil.sendJson(exchange, 200, Map.of("status", "ok", "service", "sentinel-auth-java"))
        );

        server.createContext("/api/admin-passcode/status", authHandler);
        server.createContext("/api/admin-passcode/setup", authHandler);
        server.createContext("/api/admin-passcode/verify", authHandler);
        server.createContext("/api/register", authHandler);
        server.createContext("/api/login", authHandler);
        server.createContext("/api/verify-mfa", authHandler);
        server.createContext("/api/mfa/email-otp/send", authHandler);
        server.createContext("/api/sandbox-inbox", authHandler);
        server.createContext("/api/logout", authHandler);
        server.createContext("/api/me", authHandler);

        server.createContext("/api/mfa/totp/setup", mfaHandler);
        server.createContext("/api/mfa/totp/enable", mfaHandler);
        server.createContext("/api/mfa/totp/disable", mfaHandler);
        server.createContext("/api/mfa/email/toggle", mfaHandler);
        server.createContext("/api/mfa/backup-codes/regenerate", mfaHandler);

        server.createContext("/api/user/sessions", sessionAndAdminHandler);
        server.createContext("/api/user/password", sessionAndAdminHandler);
        server.createContext("/api/user/logs", sessionAndAdminHandler);
        server.createContext("/api/user/vault", sessionAndAdminHandler);
        server.createContext("/api/admin/logs", sessionAndAdminHandler);
        server.createContext("/api/admin/users", sessionAndAdminHandler);
        server.createContext("/api/admin/unlock", sessionAndAdminHandler);

        server.createContext("/", staticHandler);
        server.start();

        System.out.println("=================================================================");
        System.out.println("SentinelAuth Enterprise MFA Server running on " + config.getServerHost() + ":" + config.getServerPort());
        System.out.println("Local Browser : http://localhost:" + config.getServerPort());
        printLanUrls(config.getServerPort());
        System.out.println("=================================================================");
    }

    private static boolean ensureDatabaseReady(AppConfig config, DatabaseConnection db) {
        try {
            db.initializeSchema();
            System.out.println("MySQL connection verified and schema initialized.");
            return true;
        } catch (SQLException initialEx) {
            Console console = System.console();
            if ((config.getDbPassword() == null || config.getDbPassword().isBlank()) && console != null) {
                char[] entered = console.readPassword(
                        "Enter MySQL password for user '%s': ",
                        config.getDbUsername()
                );
                if (entered != null) {
                    config.setDbPassword(new String(entered));
                    java.util.Arrays.fill(entered, '\0');
                    try {
                        db.initializeSchema();
                        System.out.println("MySQL connection verified and schema initialized.");
                        return true;
                    } catch (SQLException retryEx) {
                        printDbError(config, retryEx);
                        return false;
                    }
                }
            }
            printDbError(config, initialEx);
            return false;
        }
    }

    private static void printDbError(AppConfig config, SQLException ex) {
        System.err.println("=================================================================");
        System.err.println("MySQL connection failed: " + ex.getMessage());
        System.err.println("Database URL : " + config.getDbUrl());
        System.err.println("Username     : " + config.getDbUsername());
        System.err.println("Fix: Enter your MySQL password in src/main/resources/application.properties (db.password=)");
        System.err.println("     or set DB_PASSWORD in .env / environment variables, and ensure MySQL 8 is running.");
        System.err.println("=================================================================");
    }

    private static void printLanUrls(int port) {
        try {
            Enumeration<NetworkInterface> ifaces = NetworkInterface.getNetworkInterfaces();
            while (ifaces.hasMoreElements()) {
                NetworkInterface iface = ifaces.nextElement();
                if (!iface.isUp() || iface.isLoopback()) continue;
                Enumeration<InetAddress> addrs = iface.getInetAddresses();
                while (addrs.hasMoreElements()) {
                    InetAddress addr = addrs.nextElement();
                    if (addr instanceof Inet4Address) {
                        System.out.println("Mobile LAN URL: http://" + addr.getHostAddress() + ":" + port);
                    }
                }
            }
        } catch (Exception ignored) {
            // Skip LAN enumeration errors
        }
    }
}
