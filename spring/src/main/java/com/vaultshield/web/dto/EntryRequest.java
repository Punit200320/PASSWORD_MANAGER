package com.vaultshield.web.dto;

import jakarta.validation.constraints.NotBlank;

public record EntryRequest(
        String title,
        String username,
        String url,
        String notes,
        @NotBlank String password,
        String label
) {}
