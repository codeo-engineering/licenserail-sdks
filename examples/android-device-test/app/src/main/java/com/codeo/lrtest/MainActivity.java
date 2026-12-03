package com.codeo.lrtest;

import android.app.Activity;
import android.os.Build;
import android.os.Bundle;
import android.util.Log;
import android.widget.ScrollView;
import android.widget.TextView;

import com.licenserail.Fingerprints;
import com.licenserail.LicenseClient;
import com.licenserail.LicenseOptions;
import com.licenserail.Licensing;

/**
 * Runs the Java SDK on Android (YouTrack 26007-157). Pick the step with an intent extra:
 * adb shell am start -n com.codeo.lrtest/.MainActivity --es step all|check|deactivate
 * Every line goes to the screen and to logcat (tag LRTEST) as PASS, FAIL or INFO.
 */
public class MainActivity extends Activity {
    private TextView out;

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        out = new TextView(this);
        out.setPadding(32, 32, 32, 32);
        out.setTextIsSelectable(true);
        ScrollView scroll = new ScrollView(this);
        scroll.addView(out);
        setContentView(scroll);
        String step = getIntent().getStringExtra("step");
        String which = step == null ? "check" : step;
        new Thread(() -> run(which)).start();
    }

    private void log(Boolean ok, String text) {
        String line = (ok == null ? "INFO " : ok ? "PASS " : "FAIL ") + text;
        Log.i("LRTEST", line);
        runOnUiThread(() -> out.append(line + "\n\n"));
    }

    private void run(String step) {
        try {
            log(null, "step " + step + ": " + Build.MODEL + ", Android " + Build.VERSION.RELEASE + " (API " + Build.VERSION.SDK_INT + ")");
            LicenseClient c = new LicenseClient(LicenseOptions.builder()
                .serverUrl(Config.SERVER_URL).vendor(Config.VENDOR).product(Config.PRODUCT)
                .publicKeyPem(Config.PUBLIC_KEY_PEM).appVersion("1.0.0")
                .storageDir(getFilesDir().toPath())
                .build());
            log(true, "1. Client created (public key read)");
            if (step.equals("all")) runAll(c);
            else if (step.equals("deactivate")) deactivate(c);
            else { LicenseClient.CheckResult r = c.check(); log(r.isValid(), "Check: " + describe(r)); }
        } catch (Throwable t) {
            log(false, "Crashed: " + t);
            Log.e("LRTEST", "crash", t);
        }
        log(null, "DONE");
    }

    private void runAll(LicenseClient c) throws Exception {
        Licensing.Fingerprint fp = Fingerprints.android(Config.VENDOR, Config.PRODUCT, getFilesDir().toPath());
        int parts = 0;
        for (String v : new String[] { fp.machineId, fp.diskId, fp.hostName, fp.boardId }) if (!Licensing.UNAVAILABLE.equals(v)) parts++;
        log("android".equals(fp.os) && parts >= 2, "2. Device identified: os " + fp.os + ", " + parts + " of 4 identifiers");

        LicenseClient.ActivationResult a = c.activate(Config.LICENSE_KEY);
        log(a.success(), "3. Activate: " + a.message() + (a.errorCode() == null ? "" : " (" + a.errorCode() + ")"));
        if (!a.success()) return;

        LicenseClient.CheckResult local = c.evaluateLocal();
        log(local.isValid(), "4. Offline verification: " + describe(local));

        c.refresh(null);
        log(c.lastErrorCode() == null, "5. Online refresh: " + (c.lastErrorCode() == null ? "new token stored" : "refused (" + c.lastErrorCode() + ")"));

        LicenseClient.CheckResult checked = c.check();
        log(checked.isValid(), "6. check(): " + describe(checked));
    }

    private void deactivate(LicenseClient c) {
        LicenseClient.ActivationResult r = c.deactivate();
        log(r.success(), "Deactivate: " + r.message() + (r.errorCode() == null ? "" : " (" + r.errorCode() + ")"));
        LicenseClient.CheckResult after = c.evaluateLocal();
        log(after.status() == Licensing.Status.Missing, "After deactivate: status " + after.status() + " (expected Missing)");
    }

    private static String describe(LicenseClient.CheckResult r) {
        if (r.license() == null) return "status " + r.status();
        return "status " + r.status() + ", key " + r.license().key() + ", test " + r.license().isTest() + ", expires " + r.license().expiresAt();
    }
}
