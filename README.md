# SentinelAuth — Enterprise MFA & Security Console

SentinelAuth is a full-stack enterprise Multi-Factor Authentication (MFA) and Security Console project featuring:

1. **Java 17 + Maven + MySQL 8+ Backend (`pom.xml`, `database/schema.sql`, `src/main/java/com/sentinelauth/...`)**
   - Built with Java 17, `com.sun.net.httpserver.HttpServer` bound to `0.0.0.0:8080` for LAN access on desktop and mobile.
   - JDBC DAOs using `PreparedStatement` aligned with the `mfa_auth_db` schema (`users`, `otp_challenges`, `backup_codes`, `user_sessions`, `audit_logs`, `vault_profiles`, `app_settings`).
   - `jBCrypt` (cost 12) password hashing, brute-force account lockout, RFC 6238 TOTP with replay protection & ZXing QR matrix generation, 180-second UTC Email OTP delivery (`jakarta.mail` SMTP or Console/Sandbox fallback), single-use recovery backup codes, live multi-device session revocation, Game & Vault Hub, and Admin passcode gating.
   - Automatically creates the `mfa_auth_db` database and all tables on startup.
2. **Interactive Web Preview (`server.ts`, `src/`)**
   - Companion Node.js + Express + React PWA preview running on port `3000` with Cyber Midnight and Royal Gold themes.

## Running the Java 17 + MySQL 8+ App After Downloading

1. **Enter your MySQL password** (pick one option):
   - Open `src/main/resources/application.properties` and type your MySQL password after `db.password=`.
   - **Or** copy `.env.example` to `.env` and set `DB_PASSWORD=your_mysql_password`.
   - **Or** leave `db.password=` blank and run the JAR directly in a terminal—it will prompt you to type your MySQL password on startup.

   *(Optional)* Set `security.admin.passcode=` in `application.properties` (or `ADMIN_SIGNUP_PASSCODE=` in `.env`) to any passcode you want for Admin sign-up. If left blank, the first person to click **Admin** on **Sign Up** can create any 4+ character passcode directly in the UI.

2. **Build & run:**

```bash
mvn clean package
java -jar target/sentinel-auth-1.0.0.jar
```

The server binds to `0.0.0.0:8080`, initializes all MySQL tables automatically (you can also run `mysql -u root -p < database/schema.sql` manually if desired), and prints both `http://localhost:8080` and your Mobile LAN URL.

## Running the Node.js + React Preview

```bash
npm install
npm run dev
```

Opens at `http://localhost:3000`.
