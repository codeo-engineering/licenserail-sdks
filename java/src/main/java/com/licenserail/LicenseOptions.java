package com.licenserail;

import java.nio.file.Path;
import java.time.Duration;
import java.util.function.Supplier;

/** Client options; build with {@link #builder()}. */
public record LicenseOptions(String serverUrl, String vendor, String product, String publicKeyPem, String appVersion, Path storageDir, boolean refreshOnStartup,
                             Duration timeout, String machineName, Supplier<Licensing.Fingerprint> fingerprint, String keyId, Boolean virtualMachine,
                             boolean detectVirtualMachine, boolean suppressTestLicenseWarning, boolean sendMachineName, boolean includeDiskId,
                             boolean includeBoardId) {

    /** The constructor of version 0.1.8 (before sendMachineName, includeDiskId and includeBoardId): all three on. */
    public LicenseOptions(String serverUrl, String vendor, String product, String publicKeyPem, String appVersion, Path storageDir, boolean refreshOnStartup,
                          Duration timeout, String machineName, Supplier<Licensing.Fingerprint> fingerprint, String keyId, Boolean virtualMachine,
                          boolean detectVirtualMachine, boolean suppressTestLicenseWarning) {
        this(serverUrl, vendor, product, publicKeyPem, appVersion, storageDir, refreshOnStartup, timeout, machineName, fingerprint, keyId, virtualMachine,
            detectVirtualMachine, suppressTestLicenseWarning, true, true, true);
    }

    /** The constructor of version 0.1.7 (before suppressTestLicenseWarning): the test-license warning is written. */
    public LicenseOptions(String serverUrl, String vendor, String product, String publicKeyPem, String appVersion, Path storageDir, boolean refreshOnStartup,
                          Duration timeout, String machineName, Supplier<Licensing.Fingerprint> fingerprint, String keyId, Boolean virtualMachine,
                          boolean detectVirtualMachine) {
        this(serverUrl, vendor, product, publicKeyPem, appVersion, storageDir, refreshOnStartup, timeout, machineName, fingerprint, keyId, virtualMachine,
            detectVirtualMachine, false, true, true, true);
    }

    /** The constructor of version 0.1.3 (before keyId and virtual machines): no keyId, virtual machines detected. */
    public LicenseOptions(String serverUrl, String vendor, String product, String publicKeyPem, String appVersion, Path storageDir, boolean refreshOnStartup,
                          Duration timeout, String machineName, Supplier<Licensing.Fingerprint> fingerprint) {
        this(serverUrl, vendor, product, publicKeyPem, appVersion, storageDir, refreshOnStartup, timeout, machineName, fingerprint, null, null, true, false, true, true, true);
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
        private boolean sendMachineName = true, includeDiskId = true, includeBoardId = true;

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
        /**
         * false: when no machineName is set, no device name is sent (no host name or Android model), and the dashboard shows a new
         * device as "Unknown" (a device already registered keeps the name it had). A machineName you set is still sent (activate()
         * and startTrial() take no name of their own). Default true.
         */
        public Builder sendMachineName(boolean v) { sendMachineName = v; return this; }
        /**
         * false: the disk (system volume) identifier is not read (no command runs and no file is read for it) and "none" is sent in
         * its place. Decide before you ship: turning the board ID off on a device that is already activated (or turning either one
         * off under the strict matching strategy) makes it stop matching (wrong_machine); deactivate first, then activate again.
         * With the disk ID off and no board ID (includeBoardId false too, or one the device can't read, e.g. Linux without root),
         * the device is identified only by machine ID and host name; if either is missing, activation fails with
         * device_not_identified. No effect with a custom fingerprint (or on Android, which never reads it). Default true.
         */
        public Builder includeDiskId(boolean v) { includeDiskId = v; return this; }
        /**
         * false: the board (SMBIOS / platform UUID) identifier isn't collected or sent (on macOS the system query that gives the
         * serial number also returns it, and the SDK discards it) and "none" is sent in its place. Decide before you ship: turning
         * the board ID off on a device that is already activated (or turning either one off under the strict matching strategy)
         * makes it stop matching (wrong_machine); deactivate first, then activate again. With the disk ID off too, the device is
         * identified only by machine ID and host name (see includeDiskId). No effect with a custom fingerprint (or on Android,
         * which never reads it). Default true.
         */
        public Builder includeBoardId(boolean v) { includeBoardId = v; return this; }

        public LicenseOptions build() {
            if (serverUrl == null || vendor == null || product == null || publicKeyPem == null)
                throw new IllegalArgumentException("serverUrl, vendor, product and publicKeyPem are required");
            return new LicenseOptions(serverUrl, vendor, product, publicKeyPem, appVersion, storageDir, refreshOnStartup, timeout, machineName, fingerprint, keyId,
                virtualMachine, detectVirtualMachine, suppressTestLicenseWarning, sendMachineName, includeDiskId, includeBoardId);
        }
    }
}
