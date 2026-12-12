package com.sentinelauth.http;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.google.gson.JsonSyntaxException;
import com.sentinelauth.model.User;
import com.sun.net.httpserver.Headers;
import com.sun.net.httpserver.HttpExchange;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;

public final class HttpUtil {
    public static final Gson GSON = new GsonBuilder().serializeNulls().create();
    private static final int MAX_BODY_BYTES = 64 * 1024;

    private HttpUtil() {}

    public static void addSecurityHeaders(Headers headers) {
        headers.set("X-Content-Type-Options", "nosniff");
        headers.set("Referrer-Policy", "strict-origin-when-cross-origin");
        headers.set("Cache-Control", "no-store");
    }

    public static void sendJson(HttpExchange exchange, int statusCode, Object payload) throws IOException {
        addSecurityHeaders(exchange.getResponseHeaders());
        exchange.getResponseHeaders().set("Content-Type", "application/json; charset=UTF-8");
        byte[] bytes = GSON.toJson(payload).getBytes(StandardCharsets.UTF_8);
        exchange.sendResponseHeaders(statusCode, bytes.length);
        try (OutputStream os = exchange.getResponseBody()) {
            os.write(bytes);
        }
    }

    public static void sendError(HttpExchange exchange, int statusCode, String message) throws IOException {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("error", message);
        sendJson(exchange, statusCode, body);
    }

    public static JsonObject readJsonObject(HttpExchange exchange) throws IOException {
        try (InputStream is = exchange.getRequestBody();
             ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            byte[] buf = new byte[4096];
            int total = 0;
            int read;
            while ((read = is.read(buf)) != -1) {
                total += read;
                if (total > MAX_BODY_BYTES) {
                    throw new IllegalArgumentException("Request body exceeds 64KB limit.");
                }
                out.write(buf, 0, read);
            }
            String raw = out.toString(StandardCharsets.UTF_8).trim();
            if (raw.isEmpty()) {
                return new JsonObject();
            }
            return JsonParser.parseString(raw).getAsJsonObject();
        } catch (JsonSyntaxException | IllegalStateException e) {
            throw new IllegalArgumentException("Malformed JSON request body.");
        }
    }

    public static String getString(JsonObject obj, String key) {
        if (obj == null || !obj.has(key) || obj.get(key).isJsonNull()) {
            return null;
        }
        try {
            String val = obj.get(key).getAsString();
            return val != null ? val.trim() : null;
        } catch (Exception e) {
            return null;
        }
    }

    public static boolean getBoolean(JsonObject obj, String key, boolean fallback) {
        if (obj == null || !obj.has(key) || obj.get(key).isJsonNull()) {
            return fallback;
        }
        try {
            return obj.get(key).getAsBoolean();
        } catch (Exception e) {
            return fallback;
        }
    }

    public static String extractBearerToken(HttpExchange exchange) {
        String auth = exchange.getRequestHeaders().getFirst("Authorization");
        if (auth == null || !auth.startsWith("Bearer ")) {
            return null;
        }
        String token = auth.substring("Bearer ".length()).trim();
        return token.isEmpty() ? null : token;
    }

    public static String getClientIp(HttpExchange exchange) {
        String forwarded = exchange.getRequestHeaders().getFirst("X-Forwarded-For");
        if (forwarded != null && !forwarded.isBlank()) {
            return forwarded.split(",")[0].trim();
        }
        if (exchange.getRemoteAddress() != null && exchange.getRemoteAddress().getAddress() != null) {
            return exchange.getRemoteAddress().getAddress().getHostAddress();
        }
        return "127.0.0.1";
    }

    public static String getUserAgent(HttpExchange exchange) {
        String ua = exchange.getRequestHeaders().getFirst("User-Agent");
        if (ua == null || ua.isBlank()) {
            return "Unknown Client";
        }
        return ua.length() > 500 ? ua.substring(0, 500) : ua;
    }

    public static String parseDeviceLabel(String ua) {
        if (ua == null) return "Unknown Device";
        String browser = "Browser";
        if (ua.contains("Edg/")) browser = "Microsoft Edge";
        else if (ua.contains("Chrome/") && !ua.contains("Edg/")) browser = "Chrome";
        else if (ua.contains("Firefox/")) browser = "Firefox";
        else if (ua.contains("Safari/") && !ua.contains("Chrome/")) browser = "Safari";
        else if (ua.contains("curl/")) browser = "cURL";

        String os = "Desktop";
        if (ua.contains("iPhone")) os = "iPhone iOS";
        else if (ua.contains("iPad")) os = "iPadOS";
        else if (ua.contains("Android")) os = "Android";
        else if (ua.contains("Windows")) os = "Windows";
        else if (ua.contains("Macintosh") || ua.contains("Mac OS X")) os = "macOS";
        else if (ua.contains("Linux")) os = "Linux";

        return os + " — " + browser;
    }

    public static Map<String, Object> sanitizeUser(User u, int unusedBackupCodes) {
        Map<String, Object> mfa = new LinkedHashMap<>();
        mfa.put("totpEnabled", u.isTotpEnabled());
        mfa.put("emailOtpEnabled", u.isEmailOtpEnabled());
        mfa.put("backupCodesRemaining", unusedBackupCodes);
        mfa.put("mfaConfigured", u.isMfaConfigured());

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("id", u.getId());
        out.put("username", u.getUsername());
        out.put("email", u.getEmail());
        out.put("role", u.getRole());
        out.put("isActive", u.isActive());
        out.put("mfa", mfa);
        return out;
    }
}
