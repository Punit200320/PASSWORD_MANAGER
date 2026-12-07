package com.vaultshield.model;

import com.vaultshield.crypto.AesGcm.Sealed;

import java.util.ArrayList;
import java.util.List;

/**
 * On-disk vault container. JSON-serialized to the vault file.
 */
public class VaultFile {
    private VaultMeta meta;
    private KdfParams kdf;
    private Sealed wrappedDek;
    private String integrity; // HMAC-SHA256 over canonical entries
    private List<Entry> entries = new ArrayList<>();

    public VaultFile() {}

    public VaultFile(VaultMeta meta, KdfParams kdf, Sealed wrappedDek, String integrity, List<Entry> entries) {
        this.meta = meta;
        this.kdf = kdf;
        this.wrappedDek = wrappedDek;
        this.integrity = integrity;
        this.entries = entries;
    }

    public VaultMeta getMeta() { return meta; }
    public void setMeta(VaultMeta meta) { this.meta = meta; }
    public KdfParams getKdf() { return kdf; }
    public void setKdf(KdfParams kdf) { this.kdf = kdf; }
    public Sealed getWrappedDek() { return wrappedDek; }
    public void setWrappedDek(Sealed wrappedDek) { this.wrappedDek = wrappedDek; }
    public String getIntegrity() { return integrity; }
    public void setIntegrity(String integrity) { this.integrity = integrity; }
    public List<Entry> getEntries() { return entries; }
    public void setEntries(List<Entry> entries) { this.entries = entries; }
}
