package com.vaultshield.service;

import java.security.SecureRandom;

/**
 * Cryptographically-secure password generator (CSPRNG via SecureRandom).
 */
public final class PasswordGenerator {

    private static final String LOWERCASE = "abcdefghijkmnopqrstuvwxyz"; // no l
    private static final String UPPERCASE = "ABCDEFGHJKLMNPQRSTUVWXYZ"; // no I/O
    private static final String DIGITS = "23456789"; // no 0/1
    private static final String SYMBOLS = "!@#$%^&*()-_=+[]{};:,.<>?";

    private static final SecureRandom RANDOM = new SecureRandom();

    private PasswordGenerator() {}

    public static String generate(int length, boolean symbols, boolean numbers) {
        if (length < 8) length = 8;
        java.util.List<String> groups = new java.util.ArrayList<>();
        groups.add(LOWERCASE);
        groups.add(UPPERCASE);
        if (numbers) groups.add(DIGITS);
        if (symbols) groups.add(SYMBOLS);

        StringBuilder sb = new StringBuilder();
        // guarantee at least one char from each selected group
        for (String g : groups) {
            sb.append(g.charAt(RANDOM.nextInt(g.length())));
        }
        String pool = String.join("", groups);
        while (sb.length() < length) {
            sb.append(pool.charAt(RANDOM.nextInt(pool.length())));
        }
        // Fisher-Yates shuffle to avoid predictable leading group
        char[] chars = sb.toString().toCharArray();
        for (int i = chars.length - 1; i > 0; i--) {
            int j = RANDOM.nextInt(i + 1);
            char tmp = chars[i];
            chars[i] = chars[j];
            chars[j] = tmp;
        }
        return new String(chars);
    }
}
