package com.vaultshield.model;

import com.vaultshield.crypto.AesGcm.Sealed;

/**
 * A stored credential. Only non-secret metadata is cleartext; the credentials
 * live inside {@code sealed} (AES-256-GCM under the DEK).
 */
public class Entry {
    private String id;
    private String createdAt;
    private String updatedAt;
    private String label;
    private Sealed sealed;

    public Entry() {}

    public Entry(String id, String createdAt, String updatedAt, String label, Sealed sealed) {
        this.id = id;
        this.createdAt = createdAt;
        this.updatedAt = updatedAt;
        this.label = label;
        this.sealed = sealed;
    }

    public String getId() { return id; }
    public void setId(String id) { this.id = id; }
    public String getCreatedAt() { return createdAt; }
    public void setCreatedAt(String createdAt) { this.createdAt = createdAt; }
    public String getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(String updatedAt) { this.updatedAt = updatedAt; }
    public String getLabel() { return label; }
    public void setLabel(String label) { this.label = label; }
    public Sealed getSealed() { return sealed; }
    public void setSealed(Sealed sealed) { this.sealed = sealed; }
}
