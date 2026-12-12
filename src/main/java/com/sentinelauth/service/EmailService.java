package com.sentinelauth.service;

import com.sentinelauth.config.AppConfig;
import jakarta.mail.Authenticator;
import jakarta.mail.Message;
import jakarta.mail.MessagingException;
import jakarta.mail.PasswordAuthentication;
import jakarta.mail.Session;
import jakarta.mail.Transport;
import jakarta.mail.internet.InternetAddress;
import jakarta.mail.internet.MimeMessage;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.concurrent.ConcurrentHashMap;

public class EmailService {
    public record SimulatedEmail(String toEmail, String subject, String code, long expiresAt, long sentAt) {}

    private final AppConfig config;
    private final Map<Long, List<SimulatedEmail>> devInbox = new ConcurrentHashMap<>();

    public EmailService(AppConfig config) {
        this.config = config;
    }

    public boolean isSmtpConfigured() {
        return config.getSmtpHost() != null && !config.getSmtpHost().isBlank();
    }

    public void sendOtpEmail(long userId, String recipientEmail, String otpCode, long expiresAtMs) {
        String subject = "SentinelAuth One-Time Verification Code";

        if (!isSmtpConfigured()) {
            System.out.println("=========================================================");
            System.out.println("[SentinelAuth Console OTP Fallback]");
            System.out.println("Recipient : " + recipientEmail);
            System.out.println("OTP Code  : " + otpCode);
            System.out.println("Expires   : " + config.getOtpExpiryMinutes() + " minute(s)");
            System.out.println("=========================================================");

            devInbox.compute(userId, (k, existing) -> {
                List<SimulatedEmail> list = existing == null ? new ArrayList<>() : new ArrayList<>(existing);
                list.add(0, new SimulatedEmail(recipientEmail, subject, otpCode, expiresAtMs, System.currentTimeMillis()));
                if (list.size() > 5) {
                    list = list.subList(0, 5);
                }
                return list;
            });
            return;
        }

        Properties props = new Properties();
        props.put("mail.smtp.host", config.getSmtpHost());
        props.put("mail.smtp.port", String.valueOf(config.getSmtpPort()));
        props.put("mail.smtp.auth", String.valueOf(!config.getSmtpUsername().isBlank()));
        props.put("mail.smtp.starttls.enable", String.valueOf(config.isSmtpTls()));

        Session session = config.getSmtpUsername().isBlank()
                ? Session.getInstance(props)
                : Session.getInstance(props, new Authenticator() {
                    @Override
                    protected PasswordAuthentication getPasswordAuthentication() {
                        return new PasswordAuthentication(config.getSmtpUsername(), config.getSmtpPassword());
                    }
                });

        try {
            Message message = new MimeMessage(session);
            message.setFrom(new InternetAddress(config.getSmtpFrom()));
            message.setRecipients(Message.RecipientType.TO, InternetAddress.parse(recipientEmail));
            message.setSubject(subject);
            message.setText(
                    "Your SentinelAuth verification code is: " + otpCode + "\n\n" +
                    "This code expires in " + config.getOtpExpiryMinutes() + " minutes. " +
                    "If you did not attempt to sign in, change your password immediately."
            );
            Transport.send(message);
        } catch (MessagingException e) {
            throw new IllegalStateException("Failed to send OTP via SMTP", e);
        }
    }

    public List<SimulatedEmail> getSandboxInbox(long userId) {
        if (isSmtpConfigured()) {
            return Collections.emptyList();
        }
        long now = System.currentTimeMillis();
        return devInbox.getOrDefault(userId, Collections.emptyList())
                .stream()
                .filter(m -> m.expiresAt() > now)
                .toList();
    }
}
