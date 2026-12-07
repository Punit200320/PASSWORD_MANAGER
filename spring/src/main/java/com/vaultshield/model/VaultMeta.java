package com.vaultshield.model;

public record VaultMeta(
        int version,
        String name,
        String createdAt,
        String updatedAt
) {}
