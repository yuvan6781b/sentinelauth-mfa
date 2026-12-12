package com.sentinelauth.security;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;

public final class TokenUtil {
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final String BACKUP_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

    private TokenUtil() {}

    public static String generateSessionToken() {
        byte[] bytes = new byte[36];
        RANDOM.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    public static String generateNumericOtp(int digits) {
        int max = (int) Math.pow(10, digits);
        int value = RANDOM.nextInt(max);
        return String.format("%0" + digits + "d", value);
    }

    public static List<String> generateBackupCodes(int count) {
        List<String> codes = new ArrayList<>(count);
        for (int i = 0; i < count; i++) {
            StringBuilder raw = new StringBuilder(8);
            for (int j = 0; j < 8; j++) {
                raw.append(BACKUP_ALPHABET.charAt(RANDOM.nextInt(BACKUP_ALPHABET.length())));
            }
            codes.add(raw.substring(0, 4) + "-" + raw.substring(4));
        }
        return codes;
    }

    public static String hashCodeWithSalt(String plainCode) {
        byte[] saltBytes = new byte[16];
        RANDOM.nextBytes(saltBytes);
        String salt = HexFormat.of().formatHex(saltBytes);
        String normalized = plainCode.trim().toUpperCase();
        String digest = sha256Hex(salt + ":" + normalized);
        return "sha256$" + salt + "$" + digest;
    }

    public static boolean verifySaltedCode(String plainCode, String storedHash) {
        if (plainCode == null || storedHash == null) {
            return false;
        }
        String[] parts = storedHash.split("\\$");
        if (parts.length != 3 || !"sha256".equals(parts[0])) {
            return false;
        }
        String salt = parts[1];
        String expectedHex = parts[2];
        String actualHex = sha256Hex(salt + ":" + plainCode.trim().toUpperCase());

        return MessageDigest.isEqual(
                actualHex.getBytes(StandardCharsets.UTF_8),
                expectedHex.getBytes(StandardCharsets.UTF_8)
        );
    }

    private static String sha256Hex(String input) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] hash = md.digest(input.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(hash);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }
}
