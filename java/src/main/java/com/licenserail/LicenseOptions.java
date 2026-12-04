package com.licenserail;

import java.nio.file.Path;
import java.time.Duration;
import java.util.function.Supplier;

/** Client options; build with {@link #builder()}. */
public record LicenseOptions(String serverUrl, String vendor, String product, String publicKeyPem, String appVersion, Path storageDir, boolean refreshOnStartup,
                             Duration timeout, String machineName, Supplier<Licensing.Fingerprint> fingerprint, String keyId, Boolean virtualMachine,
                             boolean detectVirtualMachine, boolean suppressTestLicenseWarning) {

    /** The constructor of version 0.1.7 (before suppressTestLicenseWarning): the test-license warning is written. */
    public LicenseOptions(String serverUrl, String vendor, String product, String publicKeyPem, String appVersion, Path storageDir, boolean refreshOnStartup,
                          Duration timeout, String machineName, Supplier<Licensing.Fingerprint> fingerprint, String keyId, Boolean virtualMachine,
                          boolean detectVirtualMachine) {
        this(serverUrl, vendor, product, publicKeyPem, appVersion, storageDir, refreshOnStartup, timeout, machineName, fingerprint, keyId, virtualMachine,
            detectVirtualMachine, false);
    }

    /** The constructor of version 0.1.3 (before keyId and virtual machines): no keyId, virtual machines detected. */
    public LicenseOptions(String serverUrl, String vendor, String product, String publicKeyPem, String appVersion, Path storageDir, boolean refreshOnStartup,
                          Duration timeout, String machineName, Supplier<Licensing.Fingerprint> fingerprint) {
        this(serverUrl, vendor, product, publicKeyPem, appVersion, storageDir, refreshOnStartup, timeout, machineName, fingerprint, null, null, true, false);
    }

    public static Builder builder() { return new Builder(); }

    public static final class Builder {
        private String serverUrl, vendor, product, publicKeyPem, appVersion, machineName;
        private Path storageDir;
        private boolean refreshOnStartup;
        private Duration timeout = LicenseClient.defaultTimeout();
        private Supplier<Licensing.Fingerprint> fingerprint;
        private String keyId;
        private Boolean virtualMachine;
        private boolean detectVirtualMachine = true;
        private boolean suppressTestLicenseWarning;

        public Builder serverUrl(String v) { serverUrl = v; return this; }
        /** Your organization ID from the dashboard (ten_...; part of every device identity). */
        public Builder vendor(String v) { vendor = v; return this; }
        public Builder product(String v) { product = v; return this; }
        public Builder publicKeyPem(String v) { publicKeyPem = v; return this; }
        public Builder appVersion(String v) { appVersion = v; return this; }
        public Builder storageDir(Path v) { storageDir = v; return this; }
        public Builder refreshOnStartup(boolean v) { refreshOnStartup = v; return this; }
        public Builder timeout(Duration v) { timeout = v; return this; }
        public Builder machineName(String v) { machineName = v; return this; }
        /** Custom device id (Android: an app-scoped install id hashed with Licensing.hashComponent). */
        public Builder fingerprint(Supplier<Licensing.Fingerprint> v) { fingerprint = v; return this; }
        /** The environment's signing key id (public; from the dashboard or {@code licenserail init}); needed by startTrial(). */
        public Builder keyId(String v) { keyId = v; return this; }
        /** Sends this instead of detecting whether the app runs on a virtual machine or in a container. */
        public Builder virtualMachine(Boolean v) { virtualMachine = v; return this; }
        /** false: no detection, and no virtualMachine field in requests (the server treats it as not checked). Default true. */
        public Builder detectVirtualMachine(boolean v) { detectVirtualMachine = v; return this; }
        /** true: check() doesn't write the test-license warning to System.err (written once per process by default). */
        public Builder suppressTestLicenseWarning(boolean v) { suppressTestLicenseWarning = v; return this; }

        public LicenseOptions build() {
            if (serverUrl == null || vendor == null || product == null || publicKeyPem == null)
                throw new IllegalArgumentException("serverUrl, vendor, product and publicKeyPem are required");
            return new LicenseOptions(serverUrl, vendor, product, publicKeyPem, appVersion, storageDir, refreshOnStartup, timeout, machineName, fingerprint, keyId,
                virtualMachine, detectVirtualMachine, suppressTestLicenseWarning);
        }
    }
}
