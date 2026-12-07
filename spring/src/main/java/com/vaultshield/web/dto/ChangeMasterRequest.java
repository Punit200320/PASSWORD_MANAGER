package com.vaultshield.web.dto;

import jakarta.validation.constraints.NotBlank;

public record ChangeMasterRequest(
        @NotBlank String newMasterPassword
) {}
