package com.compat.analyzer;

import android.app.*;
import android.os.*;
import android.content.*;
import android.provider.Settings;
import android.widget.*;
import java.io.*;
import java.util.*;
import java.util.regex.*;

public class MainActivity extends Activity {
    private TextView output;
    private String report = "";
    private static final int IMPORT = 1;

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        layout.setPadding(24, 48, 24, 24);
        TextView title = new TextView(this);
        title.setText("Android Compatibility Analyzer");
        title.setTextSize(24);
        layout.addView(title);
        button(layout, "Scan device", () -> new Thread(() -> show(scan())).start());
        button(layout, "Import log file", () -> {
            Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
            intent.setType("*/*");
            intent.addCategory(Intent.CATEGORY_OPENABLE);
            startActivityForResult(intent, IMPORT);
        });
        button(layout, "Share report", () -> {
            Intent intent = new Intent(Intent.ACTION_SEND);
            intent.setType("text/plain");
            intent.putExtra(Intent.EXTRA_TEXT, report);
            startActivity(Intent.createChooser(intent, "Share diagnostics"));
        });
        ScrollView scroller = new ScrollView(this);
        output = new TextView(this);
        output.setTextIsSelectable(true);
        output.setTextSize(15);
        scroller.addView(output);
        layout.addView(scroller, new LinearLayout.LayoutParams(-1, 0, 1));
        setContentView(layout);
        new Thread(() -> show(scan())).start();
    }

    private void button(LinearLayout layout, String label, Runnable action) {
        Button button = new Button(this);
        button.setText(label);
        button.setOnClickListener(v -> action.run());
        layout.addView(button);
    }

    private void show(String text) {
        runOnUiThread(() -> {
            report = text;
            output.setText(text);
        });
    }

    private String command(String... args) {
        try {
            java.lang.Process process = new ProcessBuilder(args).redirectErrorStream(true).start();
            if (!process.waitFor(2, java.util.concurrent.TimeUnit.SECONDS)) {
                process.destroyForcibly();
                return "Unavailable";
            }
            try (BufferedReader reader = new BufferedReader(new InputStreamReader(process.getInputStream()))) {
                String first = reader.readLine();
                return first == null || first.isEmpty() ? "Unavailable" : first;
            }
        } catch (Exception ex) {
            return "Unavailable";
        }
    }

    private String scan() {
        StringBuilder out = new StringBuilder("DEVICE DIAGNOSTICS\n\n");
        out.append(Build.MANUFACTURER).append(" ").append(Build.MODEL)
                .append("\nAndroid ").append(Build.VERSION.RELEASE)
                .append(" / SDK ").append(Build.VERSION.SDK_INT)
                .append("\nBuild: ").append(Build.DISPLAY)
                .append("\nFingerprint: ").append(Build.FINGERPRINT)
                .append("\nKernel: ").append(System.getProperty("os.version"))
                .append("\nTags: ").append(Build.TAGS).append("\n");
        for (String key : new String[]{"ro.boot.verifiedbootstate","ro.boot.flash.locked",
                "ro.boot.vbmeta.device_state","ro.debuggable","ro.secure"}) {
            out.append(key).append(": ").append(command("getprop", key)).append("\n");
        }
        out.append("SELinux: ").append(command("getenforce"))
                .append("\nDeveloper settings: ").append(Settings.Global.getInt(
                        getContentResolver(), Settings.Global.DEVELOPMENT_SETTINGS_ENABLED, 0))
                .append("\nADB: ").append(Settings.Global.getInt(
                        getContentResolver(), Settings.Global.ADB_ENABLED, 0))
                .append("\n\nROOT INDICATORS\n");
        for (String path : new String[]{"/system/bin/su", "/system/xbin/su", "/sbin/su",
                "/data/adb/magisk", "/data/adb/ksu", "/data/adb/ap"}) {
            out.append(path).append(": ")
                    .append(new File(path).exists() ? "Visible" : "Not visible / restricted")
                    .append("\n");
        }
        out.append("Absence of indicators does not prove absence of root.\n\nOWN APP EXIT HISTORY\n");
        try {
            ActivityManager manager = getSystemService(ActivityManager.class);
            for (ApplicationExitInfo exit : manager.getHistoricalProcessExitReasons(getPackageName(), 0, 10)) {
                out.append(new Date(exit.getTimestamp())).append(" reason=")
                        .append(exit.getReason()).append(" status=")
                        .append(exit.getStatus()).append(" ")
                        .append(exit.getDescription()).append("\n");
            }
        } catch (Exception ex) {
            out.append("Unavailable\n");
        }
        out.append("\nOther apps' exit history requires privileged access. Import a system log to analyze them.\n");
        out.append("For security-related failures, use a supported unmodified OS or contact the app provider.");
        return out.toString();
    }

    @Override protected void onActivityResult(int request, int result, Intent data) {
        super.onActivityResult(request, result, data);
        if (request != IMPORT || result != RESULT_OK || data == null || data.getData() == null) return;
        new Thread(() -> {
            try (BufferedReader input = new BufferedReader(
                    new InputStreamReader(getContentResolver().openInputStream(data.getData())))) {
                StringBuilder out = new StringBuilder("IMPORTED LOG FINDINGS\n\n");
                Pattern pattern = Pattern.compile(
                    "FATAL EXCEPTION|Fatal signal|SIGKILL|SIG: 9|has died|am_proc_died|ANR in|dlopen failed|bad ELF magic|avc: denied|root detected|integrity check|SecurityException",
                    Pattern.CASE_INSENSITIVE);
                String line;
                int lines = 0, matches = 0;
                while ((line = input.readLine()) != null && lines < 200000) {
                    lines++;
                    if (pattern.matcher(line).find()) {
                        matches++;
                        if (matches <= 250) out.append(lines).append(": ").append(line).append("\n");
                    }
                }
                out.append("\nLines scanned: ").append(lines)
                        .append("; matching lines: ").append(matches)
                        .append(" (first 250 shown).\n");
                out.append("Matches are clues, not proof of root detection. Correlate process IDs and timestamps. ");
                out.append("Logs may contain private data; review before sharing.");
                show(out.toString());
            } catch (Exception ex) {
                show("Import failed: " + ex.getMessage());
            }
        }).start();
    }
}
