package com.sentinelauth.handler;

import com.sentinelauth.http.HttpUtil;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;

public class StaticHandler implements HttpHandler {
    private static final Map<String, String> MIME_TYPES = Map.of(
            ".html", "text/html; charset=UTF-8",
            ".css", "text/css; charset=UTF-8",
            ".js", "application/javascript; charset=UTF-8",
            ".json", "application/manifest+json; charset=UTF-8",
            ".svg", "image/svg+xml",
            ".png", "image/png",
            ".ico", "image/x-icon"
    );

    private final Path devStaticDir = Path.of("src", "main", "resources", "static").toAbsolutePath().normalize();

    @Override
    public void handle(HttpExchange exchange) throws IOException {
        if (!"GET".equalsIgnoreCase(exchange.getRequestMethod())) {
            HttpUtil.sendError(exchange, 405, "Method not allowed.");
            return;
        }

        String rawPath = exchange.getRequestURI().getPath();
        if (rawPath == null || "/".equals(rawPath)) {
            rawPath = "/index.html";
        }

        // Prevent path traversal
        if (rawPath.contains("..") || rawPath.contains("\\")) {
            HttpUtil.sendError(exchange, 400, "Invalid path.");
            return;
        }

        String normalized = rawPath.startsWith("/") ? rawPath.substring(1) : rawPath;
        byte[] content = loadAsset(normalized);

        if (content == null && !normalized.contains(".")) {
            normalized = "index.html";
            content = loadAsset(normalized);
        }

        if (content == null) {
            HttpUtil.sendError(exchange, 404, "Resource not found.");
            return;
        }

        String mime = resolveMimeType(normalized);
        exchange.getResponseHeaders().set("Content-Type", mime);
        exchange.getResponseHeaders().set("X-Content-Type-Options", "nosniff");
        exchange.sendResponseHeaders(200, content.length);
        try (OutputStream os = exchange.getResponseBody()) {
            os.write(content);
        }
    }

    private byte[] loadAsset(String relativePath) throws IOException {
        // 1. Prefer classpath (/static/...) for shaded JAR execution
        String resourcePath = "/static/" + relativePath;
        try (InputStream in = StaticHandler.class.getResourceAsStream(resourcePath)) {
            if (in != null) {
                return in.readAllBytes();
            }
        }

        // 2. Fallback to local src/main/resources/static during IDE execution
        Path resolved = devStaticDir.resolve(relativePath).normalize();
        if (!resolved.startsWith(devStaticDir)) {
            return null;
        }
        if (Files.isRegularFile(resolved)) {
            return Files.readAllBytes(resolved);
        }
        return null;
    }

    private static String resolveMimeType(String filename) {
        int dot = filename.lastIndexOf('.');
        if (dot < 0) return "application/octet-stream";
        String ext = filename.substring(dot).toLowerCase();
        return MIME_TYPES.getOrDefault(ext, "application/octet-stream");
    }
}
