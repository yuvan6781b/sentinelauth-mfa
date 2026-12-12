# SentinelAuth — Enterprise MFA & Security Console

SentinelAuth is a full-stack enterprise Multi-Factor Authentication (MFA) and Security Console project featuring:

1. **Java 17 + Maven + MySQL 8+ Capstone Backend (`pom.xml`, `database/schema.sql`, `src/main/java/com/sentinelauth/...`)**
   - Built with Java 17, `com.sun.net.httpserver.HttpServer` bound to `0.0.0.0:8080` for LAN access on iPhone, Android, and desktop.
   - JDBC DAOs using `PreparedStatement` aligned with the `mfa_auth_db` schema (`users`, `otp_challenges`, `backup_codes`, `user_sessions`, `audit_logs`).
   - `jBCrypt` (cost 12) password hashing, brute-force account lockout, RFC 6238 TOTP with replay protection & ZXing QR matrix generation, `jakarta.mail` SMTP OTP delivery (with console fallback), single-use recovery backup codes, multi-device session revocation, and Admin account unlock controls.
   - Serves the mobile-first + desktop frontend from `src/main/resources/static/`.
2. **Interactive Web Preview (`server.ts`, `src/`)**
   - Companion Node/Express + React PWA preview running on port `3000` with Cyber Midnight and Royal Gold Executive themes.

## Running the Java 17 + MySQL 8+ Capstone

1. **Create the MySQL 8+ database:**

```bash
mysql -u root -p < database/schema.sql
```

2. **Configure environment variables or `src/main/resources/application.properties`:**

```bash
export DB_URL="jdbc:mysql://localhost:3306/mfa_auth_db?useSSL=false&allowPublicKeyRetrieval=true&serverTimezone=UTC"
export DB_USER="root"
export DB_PASSWORD="your_mysql_password"
```

Leave `SMTP_HOST` blank to print Email OTP codes to the server console and local mail fallback drawer, or set `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, and `SMTP_PASSWORD` for live SMTP delivery.

3. **Build the runnable shaded JAR and start the server:**

```bash
mvn clean package
java -jar target/sentinel-auth-1.0.0.jar
```

The server binds to `0.0.0.0:8080` and prints your LAN IPv4 URLs on startup so you can open it from iPhone Safari or Android Chrome on the same Wi-Fi network.
