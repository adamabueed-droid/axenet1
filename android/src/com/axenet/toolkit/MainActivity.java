package com.axenet.toolkit;

import android.Manifest;
import android.app.Activity;
import android.app.AlertDialog;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.net.ConnectivityManager;
import android.net.DhcpInfo;
import android.net.LinkAddress;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.RouteInfo;
import android.net.Uri;
import android.net.wifi.WifiInfo;
import android.net.wifi.WifiManager;
import android.os.Build;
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

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.File;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/**
 * AXENET Android Companion Activity (axenet1 v1.2.0).
 * - Starts the bundled Go diagnostic engine (libaxenet.so) on loopback.
 * - Reads live phone network info natively via ConnectivityManager / LinkProperties / WifiManager
 *   (because Android SELinux blocks raw /proc/net/route and NETLINK_ROUTE for non-root binaries).
 * - Pushes real IP, subnet, gateway, DNS, DHCP, Wi-Fi SSID/RSSI/speed, and Public IP
 *   into http://127.0.0.1:8741/api/platform/android-netinfo on launch and every network change.
 */
public class MainActivity extends Activity {
    private static final String PREFS = "axenet_prefs";
    private static final String KEY_NODE_URL = "node_url";
    private static final String LOCAL_URL = "http://127.0.0.1:8741";
    private static final int REQ_LOCATION = 401;

    private WebView webView;
    private LinearLayout splash;
    private TextView splashStatus;
    private Process engineProc;
    private ConnectivityManager connectivityManager;
    private ConnectivityManager.NetworkCallback networkCallback;
    private final Handler mainHandler = new Handler(Looper.getMainLooper());
    private volatile boolean destroyed = false;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        connectivityManager = (ConnectivityManager) getSystemService(Context.CONNECTIVITY_SERVICE);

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
                    startActivity(new Intent(Intent.ACTION_VIEW, uri));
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
        title.setText("axenet1");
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

        splash.addView(new ProgressBar(this));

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

        // Optionally request location permission so Android returns Wi-Fi SSID (IP/gateway/DNS work without it).
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M &&
                checkSelfPermission(Manifest.permission.ACCESS_FINE_LOCATION) != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(new String[]{Manifest.permission.ACCESS_FINE_LOCATION}, REQ_LOCATION);
        }

        SharedPreferences prefs = getSharedPreferences(PREFS, MODE_PRIVATE);
        String targetUrl = prefs.getString(KEY_NODE_URL, LOCAL_URL);
        if (LOCAL_URL.equals(targetUrl)) {
            startLocalEngineAndLoad();
        } else {
            loadRemoteOrPrompt(targetUrl);
        }
    }

    @Override
    public void onRequestPermissionsResult(int requestCode, String[] permissions, int[] grantResults) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults);
        if (requestCode == REQ_LOCATION) {
            pushAndroidNetInfoAsync(true);
        }
    }

    private void registerNetworkWatcher() {
        if (connectivityManager == null || networkCallback != null || Build.VERSION.SDK_INT < Build.VERSION_CODES.N) {
            return;
        }
        networkCallback = new ConnectivityManager.NetworkCallback() {
            @Override
            public void onAvailable(Network network) {
                pushAndroidNetInfoAsync(true);
            }

            @Override
            public void onLinkPropertiesChanged(Network network, LinkProperties linkProperties) {
                pushAndroidNetInfoAsync(true);
            }

            @Override
            public void onLost(Network network) {
                pushAndroidNetInfoAsync(false);
            }
        };
        try {
            connectivityManager.registerDefaultNetworkCallback(networkCallback);
        } catch (Exception ignored) {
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
                        mainHandler.post(() -> splashStatus.setText("Local binary missing — tap here to connect remote node."));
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
            if (ok) {
                // Push native Android network config BEFORE loading WebView so first paint has real IP/gateway/subnet!
                pushAndroidNetInfoSync(true);
                registerNetworkWatcher();
            }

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

    private void pushAndroidNetInfoAsync(boolean fetchPublic) {
        new Thread(() -> pushAndroidNetInfoSync(fetchPublic)).start();
    }

    private void pushAndroidNetInfoSync(boolean fetchPublic) {
        if (destroyed || connectivityManager == null) return;
        try {
            JSONObject payload = buildAndroidNetInfo(fetchPublic);
            byte[] body = payload.toString().getBytes(StandardCharsets.UTF_8);
            URL u = new URL(LOCAL_URL + "/api/platform/android-netinfo");
            HttpURLConnection conn = (HttpURLConnection) u.openConnection();
            conn.setRequestMethod("POST");
            conn.setConnectTimeout(1500);
            conn.setReadTimeout(1500);
            conn.setDoOutput(true);
            conn.setRequestProperty("Content-Type", "application/json");
            try (OutputStream os = conn.getOutputStream()) {
                os.write(body);
            }
            conn.getResponseCode();
            conn.disconnect();
        } catch (Exception ignored) {
        }
    }

    private JSONObject buildAndroidNetInfo(boolean fetchPublic) throws Exception {
        JSONObject info = new JSONObject();
        info.put("source", "android-native");
        info.put("hostname", Build.MANUFACTURER + " " + Build.MODEL);

        Network active = connectivityManager.getActiveNetwork();
        NetworkCapabilities caps = active != null ? connectivityManager.getNetworkCapabilities(active) : null;
        LinkProperties lp = active != null ? connectivityManager.getLinkProperties(active) : null;

        String connType = "Offline";
        boolean isWifi = false;
        boolean isVpn = false;
        if (caps != null) {
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                isVpn = true;
            }
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) {
                connType = isVpn ? "Wi-Fi + VPN" : "Wi-Fi";
                isWifi = true;
            } else if (caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) {
                connType = isVpn ? "Ethernet + VPN" : "Ethernet";
            } else if (caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) {
                connType = isVpn ? "Cellular + VPN" : "Cellular";
            } else if (isVpn) {
                connType = "VPN";
            } else {
                connType = "Connected";
            }
        }
        info.put("connection_type", connType);

        String localIPv4 = "";
        String subnet = "";
        String gateway = "";
        String ifaceName = "wlan0";
        int mtu = 1500;
        JSONArray dnsArr = new JSONArray();
        JSONArray ipv4Arr = new JSONArray();
        JSONArray ipv6Arr = new JSONArray();
        JSONArray cidrArr = new JSONArray();

        if (lp != null) {
            if (lp.getInterfaceName() != null && !lp.getInterfaceName().isEmpty()) {
                ifaceName = lp.getInterfaceName();
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q && lp.getMtu() > 0) {
                mtu = lp.getMtu();
            }
            for (LinkAddress la : lp.getLinkAddresses()) {
                InetAddress addr = la.getAddress();
                int prefix = la.getPrefixLength();
                String host = addr.getHostAddress();
                if (host == null) continue;
                cidrArr.put(host + "/" + prefix);
                if (addr instanceof Inet4Address) {
                    ipv4Arr.put(host);
                    if (localIPv4.isEmpty()) {
                        localIPv4 = host;
                        subnet = calcNetworkCIDR(addr.getAddress(), prefix);
                    }
                } else {
                    int pct = host.indexOf('%');
                    ipv6Arr.put(pct >= 0 ? host.substring(0, pct) : host);
                }
            }
            for (RouteInfo ri : lp.getRoutes()) {
                if (ri.isDefaultRoute() && ri.getGateway() instanceof Inet4Address) {
                    String gw = ri.getGateway().getHostAddress();
                    if (gw != null && !"0.0.0.0".equals(gw)) {
                        gateway = gw;
                        break;
                    }
                }
            }
            for (InetAddress dns : lp.getDnsServers()) {
                String d = dns.getHostAddress();
                if (d != null && !d.isEmpty()) {
                    dnsArr.put(d);
                }
            }
        }

        // Pull Wi-Fi SSID / RSSI / link speed / DHCP server when on Wi-Fi
        if (isWifi) {
            try {
                WifiManager wm = (WifiManager) getApplicationContext().getSystemService(Context.WIFI_SERVICE);
                if (wm != null) {
                    WifiInfo wi = wm.getConnectionInfo();
                    if (wi != null) {
                        String ssid = wi.getSSID();
                        if (ssid != null && !ssid.equals("<unknown ssid>")) {
                            info.put("wifi_ssid", ssid.replaceAll("^\"|\"$", ""));
                        }
                        if (wi.getRssi() != 0 && wi.getRssi() > -127) {
                            info.put("wifi_rssi", wi.getRssi());
                        }
                        if (wi.getLinkSpeed() > 0) {
                            info.put("wifi_link_mbps", wi.getLinkSpeed());
                        }
                    }
                    DhcpInfo di = wm.getDhcpInfo();
                    if (di != null) {
                        if (di.serverAddress != 0) {
                            info.put("dhcp_server", intToIPv4(di.serverAddress));
                        }
                        if (gateway.isEmpty() && di.gateway != 0) {
                            gateway = intToIPv4(di.gateway);
                        }
                        if (localIPv4.isEmpty() && di.ipAddress != 0) {
                            localIPv4 = intToIPv4(di.ipAddress);
                            ipv4Arr.put(localIPv4);
                        }
                    }
                }
            } catch (Exception ignored) {
            }
        }

        info.put("local_ip", localIPv4);
        info.put("gateway", gateway);
        info.put("subnet", subnet);
        info.put("dns_servers", dnsArr);

        // Build clean adapter entry for Network Info screen
        JSONArray adapters = new JSONArray();
        JSONObject activeAdapter = new JSONObject();
        activeAdapter.put("name", ifaceName);
        activeAdapter.put("index", 1);
        activeAdapter.put("mac", isWifi ? "Android Private" : "—");
        activeAdapter.put("mtu", mtu);
        activeAdapter.put("is_up", active != null);
        activeAdapter.put("is_loopback", false);
        activeAdapter.put("is_virtual", isVpn);
        activeAdapter.put("ipv4", ipv4Arr);
        activeAdapter.put("ipv6", ipv6Arr);
        activeAdapter.put("cidrs", cidrArr);
        adapters.put(activeAdapter);
        info.put("adapters", adapters);

        // Fetch public IP via Android's native HTTPS stack (uses system CA trust store directly!)
        if (fetchPublic && active != null) {
            fetchPublicIPNative(info);
        }

        return info;
    }

    private void fetchPublicIPNative(JSONObject info) {
        String raw = httpGetString("https://ipinfo.io/json");
        if (raw != null) {
            try {
                JSONObject j = new JSONObject(raw);
                String ip = j.optString("ip", "");
                if (!ip.isEmpty()) {
                    info.put("public_ip", ip);
                    String org = j.optString("org", "");
                    if (!org.isEmpty()) info.put("public_isp", org);
                    List<String> locParts = new ArrayList<>();
                    if (!j.optString("city", "").isEmpty()) locParts.add(j.optString("city"));
                    if (!j.optString("country", "").isEmpty()) locParts.add(j.optString("country"));
                    if (!locParts.isEmpty()) {
                        info.put("public_location", String.join(", ", locParts));
                    }
                    return;
                }
            } catch (Exception ignored) {
            }
        }
        String raw2 = httpGetString("https://api.ipify.org?format=json");
        if (raw2 != null) {
            try {
                JSONObject j = new JSONObject(raw2);
                String ip = j.optString("ip", "");
                if (!ip.isEmpty()) info.put("public_ip", ip);
            } catch (Exception ignored) {
            }
        }
    }

    private String httpGetString(String urlStr) {
        HttpURLConnection conn = null;
        try {
            URL u = new URL(urlStr);
            conn = (HttpURLConnection) u.openConnection();
            conn.setConnectTimeout(3000);
            conn.setReadTimeout(3000);
            conn.setRequestProperty("User-Agent", "AXENET-Android/1.2");
            if (conn.getResponseCode() >= 400) return null;
            BufferedReader br = new BufferedReader(new InputStreamReader(conn.getInputStream(), StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder();
            String line;
            while ((line = br.readLine()) != null) sb.append(line);
            br.close();
            return sb.toString();
        } catch (Exception e) {
            return null;
        } finally {
            if (conn != null) conn.disconnect();
        }
    }

    private static String intToIPv4(int ip) {
        return (ip & 0xFF) + "." +
                ((ip >> 8) & 0xFF) + "." +
                ((ip >> 16) & 0xFF) + "." +
                ((ip >> 24) & 0xFF);
    }

    private static String calcNetworkCIDR(byte[] ip, int prefix) {
        if (ip == null || ip.length != 4 || prefix < 0 || prefix > 32) return "";
        int addr = ((ip[0] & 0xFF) << 24) | ((ip[1] & 0xFF) << 16) | ((ip[2] & 0xFF) << 8) | (ip[3] & 0xFF);
        int mask = prefix == 0 ? 0 : (0xFFFFFFFF << (32 - prefix));
        int net = addr & mask;
        return ((net >>> 24) & 0xFF) + "." + ((net >>> 16) & 0xFF) + "." + ((net >>> 8) & 0xFF) + "." + (net & 0xFF) + "/" + prefix;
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
        menu.add(0, 1, 0, "Refresh Network Info");
        menu.add(0, 2, 1, "Switch Node URL");
        menu.add(0, 3, 2, "Reload");
        return true;
    }

    @Override
    public boolean onOptionsItemSelected(MenuItem item) {
        if (item.getItemId() == 1) {
            pushAndroidNetInfoAsync(true);
            webView.reload();
            return true;
        }
        if (item.getItemId() == 2) {
            showNodeDialog();
            return true;
        }
        if (item.getItemId() == 3) {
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
        if (connectivityManager != null && networkCallback != null) {
            try { connectivityManager.unregisterNetworkCallback(networkCallback); } catch (Exception ignored) {}
        }
        if (engineProc != null) {
            engineProc.destroy();
            engineProc = null;
        }
        super.onDestroy();
    }
}
