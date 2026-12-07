package com.vaultshield.web.dto;

import jakarta.validation.constraints.NotBlank;

public record CreateVaultRequest(
        @NotBlank String name,
        @NotBlank String masterPassword
) {}
