package com.sentinelauth.security;

import com.google.zxing.BarcodeFormat;
import com.google.zxing.EncodeHintType;
import com.google.zxing.WriterException;
import com.google.zxing.common.BitMatrix;
import com.google.zxing.qrcode.QRCodeWriter;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.net.URLEncoder;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

public final class TotpUtil {
    private static final String BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final int PERIOD_SECONDS = 30;
    private static final int DIGITS = 6;
    private static final int DRIFT_WINDOW = 1;

    // Tracks last verified TOTP time-step per userId to block replay within the same 30s window
    private static final Map<Long, Long> LAST_USED_STEPS = new ConcurrentHashMap<>();

    private TotpUtil() {}

    public static String generateSecret() {
        byte[] bytes = new byte[20];
        RANDOM.nextBytes(bytes);
        return encodeBase32(bytes);
    }

    public static String buildOtpAuthUri(String issuer, String accountEmail, String secret) {
        String encodedIssuer = urlEncode(issuer);
        String encodedLabel = urlEncode(issuer + ":" + accountEmail);
        return String.format(
                "otpauth://totp/%s?secret=%s&issuer=%s&algorithm=SHA1&digits=%d&period=%d",
                encodedLabel, secret, encodedIssuer, DIGITS, PERIOD_SECONDS
        );
    }

    public static List<String> buildQrRows(String content) {
        try {
            QRCodeWriter writer = new QRCodeWriter();
            BitMatrix matrix = writer.encode(
                    content,
                    BarcodeFormat.QR_CODE,
                    0,
                    0,
                    Map.of(EncodeHintType.MARGIN, 0)
            );
            int width = matrix.getWidth();
            int height = matrix.getHeight();
            List<String> rows = new ArrayList<>(height);
            for (int y = 0; y < height; y++) {
                StringBuilder row = new StringBuilder(width);
                for (int x = 0; x < width; x++) {
                    row.append(matrix.get(x, y) ? '1' : '0');
                }
                rows.add(row.toString());
            }
            return rows;
        } catch (WriterException e) {
            throw new IllegalStateException("Failed to generate QR matrix", e);
        }
    }

    public static VerificationResult verifyCode(long userId, String base32Secret, String submittedCode, boolean checkReplay) {
        if (base32Secret == null || submittedCode == null) {
            return new VerificationResult(false, false);
        }
        String normalized = submittedCode.replaceAll("\\s+", "");
        if (!normalized.matches("^\\d{6}$")) {
            return new VerificationResult(false, false);
        }

        long currentStep = (System.currentTimeMillis() / 1000L) / PERIOD_SECONDS;
        byte[] submittedBytes = normalized.getBytes(StandardCharsets.UTF_8);

        for (int offset = -DRIFT_WINDOW; offset <= DRIFT_WINDOW; offset++) {
            long candidateStep = currentStep + offset;
            if (candidateStep < 0) continue;

            String expected = generateCodeAtStep(base32Secret, candidateStep);
            byte[] expectedBytes = expected.getBytes(StandardCharsets.UTF_8);

            if (MessageDigest.isEqual(submittedBytes, expectedBytes)) {
                if (checkReplay) {
                    Long lastStep = LAST_USED_STEPS.get(userId);
                    if (lastStep != null && candidateStep <= lastStep) {
                        return new VerificationResult(false, true);
                    }
                    LAST_USED_STEPS.put(userId, candidateStep);
                }
                return new VerificationResult(true, false);
            }
        }
        return new VerificationResult(false, false);
    }

    public static String generateCodeAtStep(String base32Secret, long step) {
        byte[] key = decodeBase32(base32Secret);
        byte[] counter = ByteBuffer.allocate(8).putLong(step).array();

        try {
            Mac mac = Mac.getInstance("HmacSHA1");
            mac.init(new SecretKeySpec(key, "HmacSHA1"));
            byte[] hash = mac.doFinal(counter);

            int offset = hash[hash.length - 1] & 0x0F;
            int binary = ((hash[offset] & 0x7F) << 24)
                    | ((hash[offset + 1] & 0xFF) << 16)
                    | ((hash[offset + 2] & 0xFF) << 8)
                    | (hash[offset + 3] & 0xFF);

            int otp = binary % (int) Math.pow(10, DIGITS);
            return String.format("%0" + DIGITS + "d", otp);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HMAC-SHA1 unavailable", e);
        }
    }

    public static String encodeBase32(byte[] data) {
        StringBuilder sb = new StringBuilder();
        int bits = 0;
        int value = 0;
        for (byte b : data) {
            value = (value << 8) | (b & 0xFF);
            bits += 8;
            while (bits >= 5) {
                sb.append(BASE32_ALPHABET.charAt((value >>> (bits - 5)) & 31));
                bits -= 5;
            }
        }
        if (bits > 0) {
            sb.append(BASE32_ALPHABET.charAt((value << (5 - bits)) & 31));
        }
        return sb.toString();
    }

    public static byte[] decodeBase32(String input) {
        String clean = input.toUpperCase().replaceAll("=+$", "").replaceAll("\\s+", "");
        byte[] out = new byte[(clean.length() * 5) / 8];
        int bits = 0;
        int value = 0;
        int idx = 0;

        for (char ch : clean.toCharArray()) {
            int pos = BASE32_ALPHABET.indexOf(ch);
            if (pos < 0) {
                throw new IllegalArgumentException("Invalid Base32 character");
            }
            value = (value << 5) | pos;
            bits += 5;
            if (bits >= 8) {
                out[idx++] = (byte) ((value >>> (bits - 8)) & 0xFF);
                bits -= 8;
            }
        }
        return out;
    }

    private static String urlEncode(String val) {
        return URLEncoder.encode(val, StandardCharsets.UTF_8).replace("+", "%20");
    }

    public record VerificationResult(boolean valid, boolean replayed) {}
}
