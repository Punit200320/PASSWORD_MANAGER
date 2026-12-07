package com.vaultshield.web.dto;

import jakarta.validation.constraints.NotBlank;

public record UnlockRequest(
        @NotBlank String masterPassword
) {}
