package com.axenet.toolkit;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.Intent;
import android.content.SharedPreferences;
import android.graphics.Color;
import android.net.Uri;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.view.Gravity;
import android.view.Menu;
import android.view.MenuItem;
import android.view.ViewGroup;
import android.webkit.DownloadListener;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceRequest;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.TextView;

import java.io.File;
import java.net.HttpURLConnection;
import java.net.URL;

/**
 * AXENET Android Companion Activity.
 * Starts the bundled Go diagnostic engine (libaxenet.so) on loopback
 * and presents the responsive AXENET dashboard inside a hardware-accelerated WebView.
 * Also supports connecting to a remote Windows/Linux AXENET node running with --lan.
 */
public class MainActivity extends Activity {
    private static final String PREFS = "axenet_prefs";
    private static final String KEY_NODE_URL = "node_url";
    private static final String LOCAL_URL = "http://127.0.0.1:8741";

    private WebView webView;
    private LinearLayout splash;
    private TextView splashStatus;
    private Process engineProc;
    private final Handler mainHandler = new Handler(Looper.getMainLooper());
    private volatile boolean destroyed = false;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        FrameLayout root = new FrameLayout(this);
        root.setBackgroundColor(Color.parseColor("#0B0F14"));

        webView = new WebView(this);
        webView.setBackgroundColor(Color.parseColor("#0B0F14"));
        WebSettings ws = webView.getSettings();
        ws.setJavaScriptEnabled(true);
        ws.setDomStorageEnabled(true);
        ws.setDatabaseEnabled(true);
        ws.setAllowFileAccess(false);
        ws.setMixedContentMode(WebSettings.MIXED_CONTENT_COMPATIBILITY_MODE);
        ws.setCacheMode(WebSettings.LOAD_DEFAULT);

        webView.setWebChromeClient(new WebChromeClient());
        webView.setWebViewClient(new WebViewClient() {
            @Override
            public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest request) {
                Uri uri = request.getUrl();
                if (uri.toString().contains("/api/reports/export")) {
                    Intent i = new Intent(Intent.ACTION_VIEW, uri);
                    startActivity(i);
                    return true;
                }
                return false;
            }
        });
        webView.setDownloadListener(new DownloadListener() {
            @Override
            public void onDownloadStart(String url, String ua, String cd, String mime, long len) {
                startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(url)));
            }
        });

        root.addView(webView, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));

        // Splash overlay while local engine starts
        splash = new LinearLayout(this);
        splash.setOrientation(LinearLayout.VERTICAL);
        splash.setGravity(Gravity.CENTER);
        splash.setBackgroundColor(Color.parseColor("#0B0F14"));
        splash.setPadding(48, 48, 48, 48);

        TextView title = new TextView(this);
        title.setText("AXENET");
        title.setTextColor(Color.parseColor("#38D9E8"));
        title.setTextSize(28f);
        title.setGravity(Gravity.CENTER);
        splash.addView(title);

        TextView sub = new TextView(this);
        sub.setText("Network Diagnostics & Intelligence");
        sub.setTextColor(Color.parseColor("#93A1B3"));
        sub.setTextSize(14f);
        sub.setGravity(Gravity.CENTER);
        sub.setPadding(0, 8, 0, 28);
        splash.addView(sub);

        ProgressBar pb = new ProgressBar(this);
        splash.addView(pb);

        splashStatus = new TextView(this);
        splashStatus.setText("Starting local AXENET engine…");
        splashStatus.setTextColor(Color.parseColor("#64748B"));
        splashStatus.setTextSize(12f);
        splashStatus.setGravity(Gravity.CENTER);
        splashStatus.setPadding(0, 20, 0, 0);
        splash.addView(splashStatus);

        root.addView(splash, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));

        setContentView(root);

        SharedPreferences prefs = getSharedPreferences(PREFS, MODE_PRIVATE);
        String targetUrl = prefs.getString(KEY_NODE_URL, LOCAL_URL);
        if (LOCAL_URL.equals(targetUrl)) {
            startLocalEngineAndLoad();
        } else {
            loadRemoteOrPrompt(targetUrl);
        }
    }

    private void startLocalEngineAndLoad() {
        new Thread(() -> {
            if (!isHealthy(LOCAL_URL)) {
                try {
                    String nativeDir = getApplicationInfo().nativeLibraryDir;
                    File bin = new File(nativeDir, "libaxenet.so");
                    if (bin.exists()) {
                        bin.setExecutable(true, false);
                        ProcessBuilder pb = new ProcessBuilder(
                                bin.getAbsolutePath(),
                                "--host", "127.0.0.1",
                                "--port", "8741",
                                "--no-open"
                        );
                        pb.directory(getFilesDir());
                        pb.redirectErrorStream(true);
                        engineProc = pb.start();
                    } else {
                        mainHandler.post(() -> splashStatus.setText("Local binary missing — use Menu to connect remote node."));
                    }
                } catch (Exception e) {
                    mainHandler.post(() -> splashStatus.setText("Engine start error: " + e.getMessage()));
                }
            }

            boolean ready = false;
            for (int i = 0; i < 40 && !destroyed; i++) {
                if (isHealthy(LOCAL_URL)) {
                    ready = true;
                    break;
                }
                try { Thread.sleep(200); } catch (InterruptedException ignored) {}
            }

            final boolean ok = ready;
            mainHandler.post(() -> {
                if (destroyed) return;
                if (ok) {
                    webView.loadUrl(LOCAL_URL);
                    splash.setVisibility(LinearLayout.GONE);
                } else {
                    splashStatus.setText("Could not reach local engine. Tap here to connect a remote AXENET node.");
                    splash.setOnClickListener(v -> showNodeDialog());
                }
            });
        }).start();
    }

    private void loadRemoteOrPrompt(String url) {
        splashStatus.setText("Connecting to " + url + "…");
        new Thread(() -> {
            boolean ok = isHealthy(url);
            mainHandler.post(() -> {
                if (destroyed) return;
                if (ok) {
                    webView.loadUrl(url);
                    splash.setVisibility(LinearLayout.GONE);
                } else {
                    splashStatus.setText("Remote node unreachable: " + url + "\nTap to switch back to Local Engine.");
                    splash.setOnClickListener(v -> showNodeDialog());
                }
            });
        }).start();
    }

    private boolean isHealthy(String baseUrl) {
        HttpURLConnection conn = null;
        try {
            URL u = new URL(baseUrl.replaceAll("/$", "") + "/api/health");
            conn = (HttpURLConnection) u.openConnection();
            conn.setConnectTimeout(700);
            conn.setReadTimeout(700);
            return conn.getResponseCode() == 200;
        } catch (Exception e) {
            return false;
        } finally {
            if (conn != null) conn.disconnect();
        }
    }

    private void showNodeDialog() {
        SharedPreferences prefs = getSharedPreferences(PREFS, MODE_PRIVATE);
        EditText input = new EditText(this);
        input.setHint("http://192.168.1.50:8741");
        input.setText(prefs.getString(KEY_NODE_URL, LOCAL_URL));
        new AlertDialog.Builder(this)
                .setTitle("AXENET Node URL")
                .setMessage("Use local on-device engine or connect to a Windows/Linux AXENET server started with --lan.")
                .setView(input)
                .setPositiveButton("Connect", (d, w) -> {
                    String val = input.getText().toString().trim();
                    if (val.isEmpty()) val = LOCAL_URL;
                    prefs.edit().putString(KEY_NODE_URL, val).apply();
                    splash.setVisibility(LinearLayout.VISIBLE);
                    if (LOCAL_URL.equals(val)) {
                        startLocalEngineAndLoad();
                    } else {
                        loadRemoteOrPrompt(val);
                    }
                })
                .setNeutralButton("Use Local", (d, w) -> {
                    prefs.edit().putString(KEY_NODE_URL, LOCAL_URL).apply();
                    splash.setVisibility(LinearLayout.VISIBLE);
                    startLocalEngineAndLoad();
                })
                .setNegativeButton("Cancel", null)
                .show();
    }

    @Override
    public boolean onCreateOptionsMenu(Menu menu) {
        menu.add(0, 1, 0, "Switch Node URL");
        menu.add(0, 2, 1, "Reload");
        return true;
    }

    @Override
    public boolean onOptionsItemSelected(MenuItem item) {
        if (item.getItemId() == 1) {
            showNodeDialog();
            return true;
        }
        if (item.getItemId() == 2) {
            webView.reload();
            return true;
        }
        return super.onOptionsItemSelected(item);
    }

    @Override
    public void onBackPressed() {
        if (webView != null && webView.canGoBack()) {
            webView.goBack();
        } else {
            super.onBackPressed();
        }
    }

    @Override
    protected void onDestroy() {
        destroyed = true;
        if (engineProc != null) {
            engineProc.destroy();
            engineProc = null;
        }
        super.onDestroy();
    }
}
