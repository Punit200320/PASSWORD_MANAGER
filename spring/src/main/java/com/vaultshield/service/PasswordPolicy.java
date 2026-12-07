package com.vaultshield.service;

/**
 * Advisory master-password policy + entropy estimate.
 * Used to warn (not hard-gate) on weak master passwords.
 */
public final class PasswordPolicy {

    private PasswordPolicy() {}

    public record Assessment(boolean ok, int score, double entropyBits, String[] reasons) {}

    /** Conservative lower-bound entropy estimate from character variety + length. */
    public static double estimateEntropyBits(String p) {
        int pool = 0;
        if (p.matches(".*[a-z].*")) pool += 26;
        if (p.matches(".*[A-Z].*")) pool += 26;
        if (p.matches(".*\\d.*")) pool += 10;
        if (p.matches(".*[^A-Za-z0-9].*")) pool += 33;
        if (pool == 0) return 0;
        return p.length() * Math.log(pool) / Math.log(2);
    }

    public static Assessment assess(String p) {
        double entropy = estimateEntropyBits(p);
        java.util.List<String> reasons = new java.util.ArrayList<>();
        if (p.length() < 8) reasons.add("At least 8 characters");
        if (p.length() < 12) reasons.add("12+ characters recommended");
        if (!p.matches(".*[a-z].*") || !p.matches(".*[A-Z].*")) reasons.add("Mix upper/lower case");
        if (!p.matches(".*\\d.*")) reasons.add("Add a digit");
        boolean ok = reasons.isEmpty() || entropy >= 60;
        return new Assessment(ok, entropy >= 75 ? 4 : entropy >= 60 ? 3 : entropy >= 45 ? 2 : entropy >= 30 ? 1 : 0,
                entropy, reasons.toArray(String[]::new));
    }
}
