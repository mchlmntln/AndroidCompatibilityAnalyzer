package com.compat.analyzer;

import android.app.Activity;
import android.app.ActivityManager;
import android.app.ApplicationExitInfo;
import android.content.Intent;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.provider.Settings;
import android.view.View;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import java.io.BufferedReader;
import java.io.File;
import java.io.InputStreamReader;
import java.util.Date;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class MainActivity extends Activity {
    private static final int IMPORT = 101;
    private static final int INK = Color.rgb(23, 33, 51);
    private static final int MUTED = Color.rgb(84, 99, 119);
    private static final int BLUE = Color.rgb(39, 99, 205);
    private LinearLayout layout;
    private String report = "";
    private int dp(int n) { return (int)(n * getResources().getDisplayMetrics().density + .5f); }

    private GradientDrawable rounded(int color) {
        GradientDrawable bg = new GradientDrawable();
        bg.setColor(color);
        bg.setCornerRadius(dp(14));
        return bg;
    }
    private TextView label(String value, int sp, boolean bold, int color) {
        TextView view = new TextView(this);
        view.setText(value);
        view.setTextSize(sp);
        view.setTextColor(color);
        if (bold) view.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        view.setPadding(0, dp(3), 0, dp(3));
        return view;
    }
    private void addButton(String title, Runnable action) {
        Button btn = new Button(this);
        btn.setText(title);
        btn.setAllCaps(false);
        btn.setTextColor(Color.WHITE);
        btn.setBackground(rounded(BLUE));
        LinearLayout.LayoutParams p = new LinearLayout.LayoutParams(-1, dp(50));
        p.bottomMargin = dp(9);
        layout.addView(btn, p);
        btn.setOnClickListener(v -> action.run());
    }

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        ScrollView scroll = new ScrollView(this);
        scroll.setBackgroundColor(Color.rgb(244, 247, 251));
        layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        layout.setPadding(dp(18), dp(28), dp(18), dp(28));
        scroll.addView(layout);
        setContentView(scroll);
        show("Device scan", "Checking device ...");
        new Thread(() -> show("Device scan", scan())).start();
    }

    private void show(String heading, String body) {
        runOnUiThread(() -> {
            report = heading + "\n\n" + body;
            layout.removeAllViews();
            layout.addView(label("Android Compatibility Analyzer", 23, true, INK));
            layout.addView(label("v1.1  |  Offline diagnostic toolkit", 13, false, MUTED));
            layout.addView(label(" ", 5, false, MUTED));
            addButton("Scan device", () -> new Thread(() -> show("Device scan", scan())).start());
            addButton("Import log file", () -> {
                Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
                intent.setType("*/*");
                intent.addCategory(Intent.CATEGORY_OPENABLE);
                startActivityForResult(intent, IMPORT);
            });
            addButton("Share report", () -> {
                Intent send = new Intent(Intent.ACTION_SEND);
                send.setType("text/plain");
                send.putExtra(Intent.EXTRA_TEXT, report);
                startActivity(Intent.createChooser(send, "Share report"));
            });
            LinearLayout card = new LinearLayout(this);
            card.setOrientation(LinearLayout.VERTICAL);
            card.setPadding(dp(15), dp(13), dp(15), dp(15));
            card.setBackground(rounded(Color.WHITE));
            LinearLayout.LayoutParams cp = new LinearLayout.LayoutParams(-1, -2);
            cp.topMargin = dp(9);
            layout.addView(card, cp);
            card.addView(label(heading, 19, true, INK));
            TextView text = label(body, 14, false, INK);
            text.setTextIsSelectable(true);
            text.setLineSpacing(dp(3), 1.05f);
            card.addView(text);
            layout.addView(label("No network access requested. Verify findings independently before changing firmware or security settings.", 12, false, MUTED));
        });
    }

    private String prop(String key) {
        try {
            Process process = new ProcessBuilder("/system/bin/getprop", key).start();
            String result;
            try (BufferedReader br = new BufferedReader(new InputStreamReader(process.getInputStream()))) {
                result = br.readLine();
            }
            process.destroy();
            return result == null || result.trim().isEmpty() ? "Unavailable" : result.trim();
        } catch (Exception e) { return "Unavailable"; }
    }

    private String selinux() {
        try (BufferedReader br = new BufferedReader(new InputStreamReader(new java.io.FileInputStream("/sys/fs/selinux/enforce")))) {
            String value = br.readLine();
            if ("1".equals(value)) return "Enforcing (readable)";
            if ("0".equals(value)) return "Permissive (readable)";
        } catch (Exception ignored) { }
        return "Unknown (permission restricted)";
    }

    private String scan() {
        StringBuilder b = new StringBuilder("DEVICE INFORMATION\n\n");
        b.append("Model: ").append(Build.MANUFACTURER).append(" ").append(Build.MODEL).append("\n");
        b.append("Android: ").append(Build.VERSION.RELEASE).append(" / API ").append(Build.VERSION.SDK_INT).append("\n");
        b.append("Build: ").append(Build.DISPLAY).append("\n");
        b.append("Fingerprint: ").append(Build.FINGERPRINT).append("\n");
        b.append("Kernel: ").append(System.getProperty("os.version", "Unknown")).append("\n");
        b.append("Build tags: ").append(Build.TAGS).append("\n\n");
        b.append("BOOT AND ROM PROPERTIES (REPORTED)\n\n");
        for (String key : new String[]{"ro.boot.verifiedbootstate", "ro.boot.flash.locked",
                "ro.boot.vbmeta.device_state", "ro.debuggable", "ro.secure"}) {
            b.append(key).append(": ").append(prop(key)).append("\n");
        }
        b.append("\nSECURITY SETTINGS\n\n");
        b.append("SELinux: ").append(selinux()).append("\n");
        b.append("Developer options: ").append(Settings.Global.getInt(getContentResolver(),
                Settings.Global.DEVELOPMENT_SETTINGS_ENABLED, 0) == 1 ? "On" : "Off").append("\n");
        b.append("ADB: ").append(Settings.Global.getInt(getContentResolver(),
                Settings.Global.ADB_ENABLED, 0) == 1 ? "On" : "Off").append("\n\n");
        b.append("ROOT INDICATORS (NOT A DEFINITIVE TEST)\n\n");
        boolean visible = false;
        for (String p : new String[]{"/system/bin/su", "/system/xbin/su", "/sbin/su",
                "/data/adb/magisk", "/data/adb/ksu", "/data/adb/ap"}) {
            boolean found = new File(p).exists();
            if (found) visible = true;
            b.append(found ? "[VISIBLE] " : "[UNAVAILABLE / NOT VISIBLE] ").append(p).append("\n");
        }
        b.append("Root indicators: ").append(visible ? "Present; root access not proven" :
                "Inconclusive; Android permissions can hide paths").append("\n");
        b.append("\nOWN APP EXIT HISTORY\n\n");
        try {
            ActivityManager am = getSystemService(ActivityManager.class);
            java.util.List<ApplicationExitInfo> exits = am.getHistoricalProcessExitReasons(getPackageName(), 0, 10);
            if (exits.isEmpty()) b.append("No recorded exits for this app.\n");
            for (ApplicationExitInfo exit : exits) {
                b.append(new Date(exit.getTimestamp())).append(" | reason=")
                        .append(exit.getReason()).append(" | status=")
                        .append(exit.getStatus()).append("\n");
            }
        } catch (Exception e) { b.append("Not available to this app.\n"); }
        b.append("\nOther apps' private exit histories are not accessible to an ordinary app.");
        b.append("\nAn imported system log can provide additional clues.");
        b.append("\nReported verified-boot values are not independent integrity attestation.");
        return b.toString();
    }

    @Override protected void onActivityResult(int request, int result, Intent data) {
        super.onActivityResult(request, result, data);
        if (request != IMPORT || result != RESULT_OK || data == null || data.getData() == null) return;
        Uri uri = data.getData();
        new Thread(() -> analyze(uri)).start();
    }

    private void analyze(Uri uri) {
        Pattern start = Pattern.compile("Start proc\\s+(\\d+):([^ /]+)");
        Pattern death = Pattern.compile("Process ([\\w.]+).*?\\(pid (\\d+)\\) has died");
        Pattern signal = Pattern.compile("Sending signal\\. PID:\\s*(\\d+)\\s+SIG:\\s*(\\d+)");
        Pattern hints = Pattern.compile("FATAL EXCEPTION|Fatal signal|ANR in|bad ELF magic|dlopen failed|avc: denied|SecurityException|Integrity|root detected", Pattern.CASE_INSENSITIVE);
        java.util.HashMap<String, String> processNames = new java.util.HashMap<>();
        java.util.ArrayList<String> events = new java.util.ArrayList<>();
        int total = 0, deaths = 0, signals = 0, errors = 0;
        try (BufferedReader reader = new BufferedReader(
                new InputStreamReader(getContentResolver().openInputStream(uri)))) {
            String line;
            while ((line = reader.readLine()) != null && total < 200000) {
                total++;
                Matcher launched = start.matcher(line);
                if (launched.find()) processNames.put(launched.group(1), launched.group(2));
                Matcher died = death.matcher(line);
                if (died.find()) {
                    deaths++;
                    processNames.put(died.group(2), died.group(1));
                    if (events.size() < 120) events.add("EXIT [" + died.group(1) + "] " + line);
                }
                Matcher killed = signal.matcher(line);
                if (killed.find()) {
                    signals++;
                    String name = processNames.containsKey(killed.group(1)) ? processNames.get(killed.group(1)) : "PID " + killed.group(1);
                    if (events.size() < 120) events.add("SIGNAL [" + name + "] " + line);
                }
                if (hints.matcher(line).find()) {
                    errors++;
                    if (events.size() < 120) events.add("CLUE " + line);
                }
            }
            StringBuilder b = new StringBuilder();
            b.append("Lines processed: ").append(total).append("\n");
            b.append("App exits: ").append(deaths).append("\n");
            b.append("Process signals: ").append(signals).append("\n");
            b.append("Other clues: ").append(errors).append("\n\n");
            for (String event : events) b.append(event).append("\n\n");
            if (events.size() == 120) b.append("Only the first 120 findings are shown.\n");
            b.append("\nInterpretation:\n");
            b.append("SIGKILL indicates forced termination, not necessarily root detection. ");
            b.append("Compare timestamps, process IDs and nearby native errors before assigning a cause. ");
            b.append("Logs can include unrelated apps. This is heuristic analysis only.\n");
            b.append("Review sensitive data before sharing.");
            show("Imported log analysis", b.toString());
        } catch (Exception e) {
            show("Import error", "Cannot read log: " + e.getMessage());
        }
    }
}
