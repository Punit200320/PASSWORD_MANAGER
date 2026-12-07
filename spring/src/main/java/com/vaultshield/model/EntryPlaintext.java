package com.vaultshield.model;

/** Plaintext form of an entry after decryption. */
public record EntryPlaintext(
        String title,
        String username,
        String url,
        String notes,
        String password
) {}
