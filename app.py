from flask import Flask, request, jsonify, render_template, Response
import os, re, json, base64, uuid, urllib.request, urllib.error, io, zipfile, time
from PIL import Image

app = Flask(__name__)

@app.errorhandler(Exception)
def handle_any_error(e):
    """Kabhi bhi koi unexpected crash ho, HTML error page ki jagah
    hamesha JSON bhejo — taaki frontend ka res.json() kabhi fail na ho."""
    import traceback
    code = getattr(e, "code", 500)
    if not isinstance(code, int):
        code = 500
    traceback.print_exc()
    return jsonify({"success": False, "error": f"Server error: {e}"}), code

GITHUB_TOKEN = os.environ.get("GITHUB_TOKEN", "")
GITHUB_OWNER = os.environ.get("GITHUB_OWNER", "")
GITHUB_REPO  = os.environ.get("GITHUB_REPO", "apk-builds")

# ══════════════════════════════════════════════════════════════════════════════
#  FIREBASE (Realtime Database) — PERSISTENT SERVER STORAGE
#  Render (aur is jaisi free-tier hosting) ka disk "ephemeral" hota hai — server
#  restart/redeploy hone par sab file-based data (AD_SESSIONS, APP_REGISTRY, push
#  messages) khatam ho jaata tha. Ab ye sab Firebase Realtime Database mein bhi
#  save hote hain (same DB jo frontend "My Apps" ke liye already use kar raha hai),
#  isliye server restart ho bhi jaaye to custom API keys / push channels zinda
#  rehte hain. Firebase down/unreachable ho to local file par silently fallback
#  ho jaata hai — app kabhi crash nahi karta.
# ══════════════════════════════════════════════════════════════════════════════
FIREBASE_DB_URL    = os.environ.get("FIREBASE_DB_URL", "https://upi-raja-default-rtdb.firebaseio.com").rstrip("/")
FIREBASE_DB_SECRET = os.environ.get("FIREBASE_DB_SECRET", "")  # optional: Firebase "Legacy Database Secret"

def _fb_url(path):
    q = f"?auth={FIREBASE_DB_SECRET}" if FIREBASE_DB_SECRET else ""
    return f"{FIREBASE_DB_URL}/{path}.json{q}"

def fb_get(path, default=None):
    """Firebase Realtime Database se ek path read karo (REST API se, koi extra
    library nahi chahiye). Kuch bhi fail ho (network/URL na set ho) to default."""
    if not FIREBASE_DB_URL:
        return default
    try:
        req = urllib.request.Request(_fb_url(path), method="GET")
        with urllib.request.urlopen(req, timeout=8) as r:
            raw = r.read().decode("utf-8") or "null"
            data = json.loads(raw)
            return data if data is not None else default
    except Exception:
        return default

def fb_set(path, value):
    """Firebase Realtime Database mein ek path pe value likho (PUT = overwrite)."""
    if not FIREBASE_DB_URL:
        return False
    try:
        body = json.dumps(value).encode("utf-8")
        req = urllib.request.Request(_fb_url(path), data=body, method="PUT")
        req.add_header("Content-Type", "application/json")
        with urllib.request.urlopen(req, timeout=8) as r:
            r.read()
            return True
    except Exception:
        return False

AD_SESSIONS = {}  # api_key -> session dict (in-memory cache; source of truth = Firebase)

PKG_RE = re.compile(r'^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$')

# ══════════════════════════════════════════════════════════════════════════════
#  ANDROID PERMISSIONS CATALOG (auto-added feature)
#  Har permission: id (frontend/backend ke beech key), full manifest name,
#  label (UI), group (UI section), dangerous (True = runtime popup maangta hai).
#  INTERNET aur ACCESS_NETWORK_STATE hamesha add hoti hain (manifest mein already
#  hardcoded hain), isliye yahan list mein nahi hain — duplicate nahi hongi.
# ══════════════════════════════════════════════════════════════════════════════
PERMISSIONS = [
    # Camera & Microphone
    {"id": "CAMERA",                       "name": "android.permission.CAMERA",                       "label": "Camera",                          "group": "Camera & Microphone",   "dangerous": True},
    {"id": "RECORD_AUDIO",                 "name": "android.permission.RECORD_AUDIO",                 "label": "Microphone",                      "group": "Camera & Microphone",   "dangerous": True},
    {"id": "MODIFY_AUDIO_SETTINGS",        "name": "android.permission.MODIFY_AUDIO_SETTINGS",        "label": "Modify Audio Settings",           "group": "Camera & Microphone",   "dangerous": False},

    # Location
    {"id": "ACCESS_FINE_LOCATION",         "name": "android.permission.ACCESS_FINE_LOCATION",         "label": "Precise Location",                "group": "Location",               "dangerous": True},
    {"id": "ACCESS_COARSE_LOCATION",       "name": "android.permission.ACCESS_COARSE_LOCATION",       "label": "Approximate Location",            "group": "Location",               "dangerous": True},
    {"id": "ACCESS_BACKGROUND_LOCATION",   "name": "android.permission.ACCESS_BACKGROUND_LOCATION",   "label": "Background Location",             "group": "Location",               "dangerous": True},

    # Contacts & Calendar
    {"id": "READ_CONTACTS",                "name": "android.permission.READ_CONTACTS",                "label": "Read Contacts",                   "group": "Contacts & Calendar",    "dangerous": True},
    {"id": "WRITE_CONTACTS",               "name": "android.permission.WRITE_CONTACTS",               "label": "Write Contacts",                  "group": "Contacts & Calendar",    "dangerous": True},
    {"id": "GET_ACCOUNTS",                 "name": "android.permission.GET_ACCOUNTS",                 "label": "Get Accounts",                    "group": "Contacts & Calendar",    "dangerous": True},
    {"id": "READ_CALENDAR",                "name": "android.permission.READ_CALENDAR",                "label": "Read Calendar",                   "group": "Contacts & Calendar",    "dangerous": True},
    {"id": "WRITE_CALENDAR",               "name": "android.permission.WRITE_CALENDAR",               "label": "Write Calendar",                  "group": "Contacts & Calendar",    "dangerous": True},

    # Storage & Media
    {"id": "READ_EXTERNAL_STORAGE",        "name": "android.permission.READ_EXTERNAL_STORAGE",        "label": "Read Storage",                    "group": "Storage & Media",        "dangerous": True},
    {"id": "WRITE_EXTERNAL_STORAGE",       "name": "android.permission.WRITE_EXTERNAL_STORAGE",       "label": "Write Storage",                   "group": "Storage & Media",        "dangerous": True},
    {"id": "READ_MEDIA_IMAGES",            "name": "android.permission.READ_MEDIA_IMAGES",            "label": "Read Media Images",                "group": "Storage & Media",        "dangerous": True},
    {"id": "READ_MEDIA_VIDEO",             "name": "android.permission.READ_MEDIA_VIDEO",             "label": "Read Media Videos",                "group": "Storage & Media",        "dangerous": True},
    {"id": "READ_MEDIA_AUDIO",             "name": "android.permission.READ_MEDIA_AUDIO",             "label": "Read Media Audio",                 "group": "Storage & Media",        "dangerous": True},
    {"id": "READ_MEDIA_VISUAL_USER_SELECTED","name": "android.permission.READ_MEDIA_VISUAL_USER_SELECTED","label": "Selected Photos/Videos",       "group": "Storage & Media",        "dangerous": True},

    # Phone & Call Logs
    {"id": "CALL_PHONE",                   "name": "android.permission.CALL_PHONE",                   "label": "Call Phone",                      "group": "Phone & Call Logs",      "dangerous": True},
    {"id": "READ_PHONE_STATE",             "name": "android.permission.READ_PHONE_STATE",             "label": "Read Phone State",                 "group": "Phone & Call Logs",      "dangerous": True},
    {"id": "READ_PHONE_NUMBERS",           "name": "android.permission.READ_PHONE_NUMBERS",           "label": "Read Phone Numbers",               "group": "Phone & Call Logs",      "dangerous": True},
    {"id": "READ_CALL_LOG",                "name": "android.permission.READ_CALL_LOG",                "label": "Read Call Log",                    "group": "Phone & Call Logs",      "dangerous": True},
    {"id": "WRITE_CALL_LOG",               "name": "android.permission.WRITE_CALL_LOG",               "label": "Write Call Log",                   "group": "Phone & Call Logs",      "dangerous": True},
    {"id": "ADD_VOICEMAIL",                "name": "com.android.voicemail.permission.ADD_VOICEMAIL",  "label": "Add Voicemail",                    "group": "Phone & Call Logs",      "dangerous": True},
    {"id": "USE_SIP",                      "name": "android.permission.USE_SIP",                      "label": "Use SIP",                          "group": "Phone & Call Logs",      "dangerous": True},
    {"id": "ANSWER_PHONE_CALLS",           "name": "android.permission.ANSWER_PHONE_CALLS",           "label": "Answer Phone Calls",               "group": "Phone & Call Logs",      "dangerous": True},

    # SMS & MMS
    {"id": "SEND_SMS",                     "name": "android.permission.SEND_SMS",                     "label": "Send SMS",                         "group": "SMS & MMS",              "dangerous": True},
    {"id": "RECEIVE_SMS",                  "name": "android.permission.RECEIVE_SMS",                  "label": "Receive SMS",                      "group": "SMS & MMS",              "dangerous": True},
    {"id": "READ_SMS",                     "name": "android.permission.READ_SMS",                     "label": "Read SMS",                         "group": "SMS & MMS",              "dangerous": True},
    {"id": "RECEIVE_WAP_PUSH",             "name": "android.permission.RECEIVE_WAP_PUSH",             "label": "Receive WAP Push",                 "group": "SMS & MMS",              "dangerous": True},
    {"id": "RECEIVE_MMS",                  "name": "android.permission.RECEIVE_MMS",                  "label": "Receive MMS",                      "group": "SMS & MMS",              "dangerous": True},

    # Sensors & Activity
    {"id": "BODY_SENSORS",                 "name": "android.permission.BODY_SENSORS",                 "label": "Body Sensors",                     "group": "Sensors & Activity",     "dangerous": True},
    {"id": "BODY_SENSORS_BACKGROUND",      "name": "android.permission.BODY_SENSORS_BACKGROUND",      "label": "Body Sensors (Background)",        "group": "Sensors & Activity",     "dangerous": True},
    {"id": "ACTIVITY_RECOGNITION",         "name": "android.permission.ACTIVITY_RECOGNITION",         "label": "Physical Activity",                "group": "Sensors & Activity",     "dangerous": True},

    # Bluetooth & Wireless
    {"id": "BLUETOOTH",                    "name": "android.permission.BLUETOOTH",                    "label": "Bluetooth",                        "group": "Bluetooth & Wireless",   "dangerous": False},
    {"id": "BLUETOOTH_ADMIN",              "name": "android.permission.BLUETOOTH_ADMIN",              "label": "Bluetooth Admin",                  "group": "Bluetooth & Wireless",   "dangerous": False},
    {"id": "BLUETOOTH_CONNECT",            "name": "android.permission.BLUETOOTH_CONNECT",            "label": "Bluetooth Connect",                "group": "Bluetooth & Wireless",   "dangerous": True},
    {"id": "BLUETOOTH_SCAN",               "name": "android.permission.BLUETOOTH_SCAN",               "label": "Bluetooth Scan",                   "group": "Bluetooth & Wireless",   "dangerous": True},
    {"id": "BLUETOOTH_ADVERTISE",          "name": "android.permission.BLUETOOTH_ADVERTISE",          "label": "Bluetooth Advertise",               "group": "Bluetooth & Wireless",   "dangerous": True},
    {"id": "NEARBY_WIFI_DEVICES",          "name": "android.permission.NEARBY_WIFI_DEVICES",          "label": "Nearby Wifi Devices",               "group": "Bluetooth & Wireless",   "dangerous": True},
    {"id": "ACCESS_WIFI_STATE",            "name": "android.permission.ACCESS_WIFI_STATE",            "label": "Access Wifi State",                 "group": "Bluetooth & Wireless",   "dangerous": False},
    {"id": "CHANGE_WIFI_STATE",            "name": "android.permission.CHANGE_WIFI_STATE",            "label": "Change Wifi State",                 "group": "Bluetooth & Wireless",   "dangerous": False},
    {"id": "CHANGE_NETWORK_STATE",         "name": "android.permission.CHANGE_NETWORK_STATE",         "label": "Change Network State",              "group": "Bluetooth & Wireless",   "dangerous": False},

    # Notifications & Alerts
    {"id": "POST_NOTIFICATIONS",           "name": "android.permission.POST_NOTIFICATIONS",           "label": "Post Notifications",                "group": "Notifications & Alerts", "dangerous": True},
    {"id": "ACCESS_NOTIFICATION_POLICY",   "name": "android.permission.ACCESS_NOTIFICATION_POLICY",   "label": "Notification Policy Access",        "group": "Notifications & Alerts", "dangerous": False},
    {"id": "SCHEDULE_EXACT_ALARM",         "name": "android.permission.SCHEDULE_EXACT_ALARM",         "label": "Schedule Exact Alarm",               "group": "Notifications & Alerts", "dangerous": False},

    # Other
    {"id": "VIBRATE",                      "name": "android.permission.VIBRATE",                      "label": "Vibrate",                           "group": "Other",                  "dangerous": False},
    {"id": "WAKE_LOCK",                    "name": "android.permission.WAKE_LOCK",                    "label": "Wake Lock (Keep Screen On)",        "group": "Other",                  "dangerous": False},
    {"id": "FOREGROUND_SERVICE",           "name": "android.permission.FOREGROUND_SERVICE",           "label": "Foreground Service",                "group": "Other",                  "dangerous": False},
    {"id": "REQUEST_INSTALL_PACKAGES",     "name": "android.permission.REQUEST_INSTALL_PACKAGES",     "label": "Install Packages",                  "group": "Other",                  "dangerous": False},
    {"id": "USE_BIOMETRIC",                "name": "android.permission.USE_BIOMETRIC",                "label": "Use Biometric",                     "group": "Other",                  "dangerous": False},
    {"id": "USE_FINGERPRINT",              "name": "android.permission.USE_FINGERPRINT",              "label": "Use Fingerprint",                   "group": "Other",                  "dangerous": False},
    {"id": "QUERY_ALL_PACKAGES",           "name": "android.permission.QUERY_ALL_PACKAGES",           "label": "Query All Packages",                "group": "Other",                  "dangerous": False},
]
PERMISSIONS_BY_ID = {p["id"]: p for p in PERMISSIONS}


def _perm_gate_imports():
    """Runtime permission gate ke liye extra imports (auto-added feature)."""
    return ("import android.Manifest;\n"
            "import android.content.Intent;\n"
            "import android.content.pm.PackageManager;\n"
            "import android.net.Uri;\n"
            "import android.provider.Settings;\n"
            "import androidx.core.app.ActivityCompat;\n"
            "import androidx.core.content.ContextCompat;\n"
            "import java.util.ArrayList;\n"
            "import java.util.List;\n")


def _perm_gate_fields(dangerous_names):
    arr = ", ".join(f'"{n}"' for n in dangerous_names)
    return (f'    private static final String[] RUNTIME_PERMISSIONS = {{ {arr} }};\n'
            '    private static final int PERM_REQUEST_CODE = 9101;\n'
            '    private View permOverlay;\n')


def _perm_gate_oncreate_block():
    """setContentView() ke turant baad insert hota hai — sabse pehle permission check.
    Agar koi permission pending hai to overlay dikhao + request karo + onCreate se
    turant return kar do (aage ka existing code bilkul touch/edit nahi hota,
    sirf skip hota hai jab tak permissions allow na ho jaayein)."""
    return """
        // ══ Runtime Permissions Gate (auto-added) — app open hote hi sabse pehle check ══
        permOverlay = findViewById(R.id.permOverlay);
        Button btnGrantPermissions = findViewById(R.id.btnGrantPermissions);
        Button btnOpenSettings     = findViewById(R.id.btnOpenSettings);
        if (btnGrantPermissions != null) btnGrantPermissions.setOnClickListener(v -> requestNeededPermissions());
        if (btnOpenSettings != null)     btnOpenSettings.setOnClickListener(v -> openAppSettings());
        if (!allPermissionsGranted()) {
            if (permOverlay != null) permOverlay.setVisibility(View.VISIBLE);
            requestNeededPermissions();
            return; // jab tak user permissions allow nahi karta, app aage nahi badhega
        } else if (permOverlay != null) {
            permOverlay.setVisibility(View.GONE);
        }
"""


def _perm_gate_methods():
    """Class ke andar, end mein add hone waale helper methods (auto-added feature)."""
    return """
    private boolean allPermissionsGranted() {
        if (RUNTIME_PERMISSIONS.length == 0) return true;
        for (String p : RUNTIME_PERMISSIONS) {
            if (ContextCompat.checkSelfPermission(this, p) != PackageManager.PERMISSION_GRANTED) return false;
        }
        return true;
    }

    private void requestNeededPermissions() {
        if (RUNTIME_PERMISSIONS.length == 0) return;
        List<String> need = new ArrayList<>();
        for (String p : RUNTIME_PERMISSIONS) {
            if (ContextCompat.checkSelfPermission(this, p) != PackageManager.PERMISSION_GRANTED) need.add(p);
        }
        if (!need.isEmpty()) {
            ActivityCompat.requestPermissions(this, need.toArray(new String[0]), PERM_REQUEST_CODE);
        }
    }

    private void openAppSettings() {
        Intent intent = new Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS);
        Uri uri = Uri.fromParts("package", getPackageName(), null);
        intent.setData(uri);
        startActivity(intent);
    }

    @Override
    public void onRequestPermissionsResult(int requestCode, String[] permissions, int[] grantResults) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults);
        if (requestCode == PERM_REQUEST_CODE) {
            if (allPermissionsGranted()) {
                recreate(); // sab permissions mil gayi — activity fresh restart, ab normal flow chalega
            } else {
                Toast.makeText(this, "App chalane ke liye permissions allow karna zaroori hai", Toast.LENGTH_LONG).show();
            }
        }
    }
"""


def _origin_host_java(content_type, content_value):
    """content_type == 'url' hone par uska host Java string literal mein nikaalo,
    warna null (raw HTML content ka koi fixed 'apni site' host nahi hota)."""
    if content_type == "url":
        try:
            from urllib.parse import urlparse
            host = urlparse(content_value).hostname or ""
        except Exception:
            host = ""
        if host:
            esc = host.replace('\\', '\\\\').replace('"', '\\"')
            return f'"{esc}"'
    return "null"


def _external_link_method():
    """WebView ke andar jo bhi link apni site (ORIGINAL_HOST) se BAAHAR jaata hai —
    ya raw HTML content (jiska koi fixed host nahi hota) ke andar koi bhi http(s)
    link — use app ke andar load nahi karte, seedha default browser mein khol dete
    hain. tel:, mailto:, whatsapp:, intent:, market:// jaise scheme bhi seedha
    external app/browser ko bhej dete hain, WebView error nahi dikhata."""
    return """
    private boolean openExternalIfNeeded(String url) {
        if (url.startsWith("ads://") || url.startsWith("javascript:")
                || url.startsWith("about:") || url.startsWith("data:")) return false;
        if (url.startsWith("http://") || url.startsWith("https://")) {
            String host = Uri.parse(url).getHost();
            if (ORIGINAL_HOST != null && host != null && host.equalsIgnoreCase(ORIGINAL_HOST)) {
                return false; // apni hi site ka link — WebView ke andar hi khulega
            }
            try { startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(url))); }
            catch (Exception e) { return false; }
            return true; // dusri site ka link — browser mein khula
        }
        // tel:, mailto:, whatsapp:, intent:, market:// waghera — external app/browser
        try { startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(url))); return true; }
        catch (Exception e) { return false; }
    }
"""


def _update_check_method(pkg, host, version):
    """Force-update: app khulte hi background thread me apna latest version
    server se check karta hai. Server ka version isse zyada mile to ek
    non-cancelable popup dikhta hai jisme sirf 'Update Now' button hota hai —
    click karne par naya app link browser me khulta hai aur ye activity
    band ho jaati hai (purana version aage nahi badhta). Internet na ho ya
    server down ho to app normal chalta rehta hai — koi crash/block nahi."""
    if not host:
        return ""
    return f"""
    private void checkForUpdate() {{
        new Thread(() -> {{
            try {{
                java.net.URL url = new java.net.URL("{host}/api/version/{pkg}");
                java.net.HttpURLConnection c = (java.net.HttpURLConnection) url.openConnection();
                c.setConnectTimeout(8000);
                c.setReadTimeout(8000);
                java.io.InputStream is = c.getInputStream();
                java.util.Scanner sc = new java.util.Scanner(is, "UTF-8").useDelimiter("\\\\A");
                String body = sc.hasNext() ? sc.next() : "{{}}";
                is.close();
                org.json.JSONObject o = new org.json.JSONObject(body);
                if (o.optBoolean("success", false)) {{
                    int serverVersion = o.optInt("version", {version});
                    final String updateUrl = o.optString("update_url", "");
                    if (serverVersion > {version} && !updateUrl.isEmpty()) {{
                        runOnUiThread(() -> showForceUpdateDialog(updateUrl));
                    }}
                }}
            }} catch (Exception e) {{ /* offline ya server down — silently ignore */ }}
        }}).start();
    }}

    private void showForceUpdateDialog(String updateUrl) {{
        if (isFinishing()) return;
        new android.app.AlertDialog.Builder(this)
            .setTitle("Update Available")
            .setMessage("Is app ka naya version aa gaya hai. Aage badhne ke liye update karo.")
            .setCancelable(false)
            .setPositiveButton("Update Now", (dialog, which) -> {{
                try {{ startActivity(new android.content.Intent(android.content.Intent.ACTION_VIEW, android.net.Uri.parse(updateUrl))); }}
                catch (Exception e) {{ /* ignore */ }}
                finish();
            }})
            .show();
    }}
"""


def _push_foreground_methods_java():
    """Foreground polling (Handler) — jab app khula ho tab har 25 second mein
    ek check karta hai aur naya message aane par system notification dikhata hai.
    Notification pe click karne par app khulta hai (PendingIntent → MainActivity).
    POST_NOTIFICATIONS permission check is showNotificationFromActivity() mein hai —
    but ye blocking gate mein NAHI hai, isliye app bina permission ke bhi khulta hai."""
    return """
    // ── Foreground push polling (app khula ho to faster check) ──────────────
    private void startForegroundPushPolling() {
        handler.postDelayed(pushPollRunnable, 4000);
    }
    private final Runnable pushPollRunnable = new Runnable() {
        @Override public void run() {
            checkPushForeground();
            handler.postDelayed(this, 25000);
        }
    };
    private void checkPushForeground() {
        if (PUSH_CHECK_URL.isEmpty()) return;
        new Thread(() -> {
            try {
                java.net.URL url = new java.net.URL(PUSH_CHECK_URL);
                java.net.HttpURLConnection c = (java.net.HttpURLConnection) url.openConnection();
                c.setConnectTimeout(8000); c.setReadTimeout(8000);
                java.io.InputStream is = c.getInputStream();
                java.util.Scanner sc = new java.util.Scanner(is, "UTF-8").useDelimiter("\\\\A");
                String body = sc.hasNext() ? sc.next() : "{}";
                is.close();
                org.json.JSONObject o   = new org.json.JSONObject(body);
                org.json.JSONObject msg = o.optJSONObject("message");
                if (msg != null) {
                    String id   = msg.optString("id", "");
                    String text = msg.optString("text", "");
                    android.content.SharedPreferences prefs =
                        getSharedPreferences("push_prefs", MODE_PRIVATE);
                    String lastId = prefs.getString("last_id", "");
                    if (!id.isEmpty() && !id.equals(lastId) && !text.isEmpty()) {
                        prefs.edit().putString("last_id", id).apply();
                        runOnUiThread(() -> showNotificationFromActivity(text));
                    }
                }
            } catch (Exception ignored) {}
        }).start();
    }
    private void showNotificationFromActivity(String text) {
        try {
            if (android.os.Build.VERSION.SDK_INT >= 33 &&
                    androidx.core.content.ContextCompat.checkSelfPermission(this,
                        android.Manifest.permission.POST_NOTIFICATIONS)
                    != android.content.pm.PackageManager.PERMISSION_GRANTED) return;
            android.app.NotificationManager nm =
                (android.app.NotificationManager) getSystemService(NOTIFICATION_SERVICE);
            if (nm == null) return;
            String ch = "push_channel";
            if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.O) {
                nm.createNotificationChannel(new android.app.NotificationChannel(
                    ch, "Notifications", android.app.NotificationManager.IMPORTANCE_HIGH));
            }
            android.content.Intent openIntent = new android.content.Intent(this, MainActivity.class);
            openIntent.setFlags(android.content.Intent.FLAG_ACTIVITY_NEW_TASK |
                                android.content.Intent.FLAG_ACTIVITY_CLEAR_TOP);
            int piFlags = (android.os.Build.VERSION.SDK_INT >= 23)
                ? android.app.PendingIntent.FLAG_IMMUTABLE | android.app.PendingIntent.FLAG_UPDATE_CURRENT
                : android.app.PendingIntent.FLAG_UPDATE_CURRENT;
            android.app.PendingIntent pi = android.app.PendingIntent.getActivity(
                this, 7733, openIntent, piFlags);
            androidx.core.app.NotificationCompat.Builder b =
                new androidx.core.app.NotificationCompat.Builder(this, ch)
                    .setSmallIcon(android.R.drawable.ic_dialog_info)
                    .setContentTitle(getString(R.string.app_name))
                    .setContentText(text)
                    .setStyle(new androidx.core.app.NotificationCompat.BigTextStyle().bigText(text))
                    .setAutoCancel(true)
                    .setPriority(androidx.core.app.NotificationCompat.PRIORITY_HIGH)
                    .setContentIntent(pi);
            nm.notify(7733, b.build());
        } catch (Exception ignored) {}
    }
    // POST_NOTIFICATIONS permission request — non-blocking (app waise bhi khul chuka hai)
    private void requestPushPermissionIfNeeded() {
        if (android.os.Build.VERSION.SDK_INT >= 33 &&
                androidx.core.content.ContextCompat.checkSelfPermission(this,
                    android.Manifest.permission.POST_NOTIFICATIONS)
                != android.content.pm.PackageManager.PERMISSION_GRANTED) {
            ActivityCompat.requestPermissions(this,
                new String[]{android.Manifest.permission.POST_NOTIFICATIONS}, 9201);
        }
    }
"""


def make_push_receiver_java(pkg, push_check_url):
    """PushCheckReceiver.java — alag BroadcastReceiver file.
    AlarmManager ke through background mein (app band hone ke baad bhi) har
    ~60 second mein server check karta hai. Naya message mile to system tray
    mein notification dikhata hai. Notification pe click se app khulta hai.
    BOOT_COMPLETED bhi handle karta hai (phone restart ke baad alarm dobara start)."""
    return f"""package {pkg};

import android.app.AlarmManager;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.os.Build;
import androidx.core.app.NotificationCompat;

public class PushCheckReceiver extends BroadcastReceiver {{

    static final String ACTION    = "{pkg}.PUSH_CHECK";
    static final String PREF_FILE = "push_prefs";
    static final String PREF_ID   = "last_id";
    static final String CH_ID     = "push_channel";
    static final int    NOTIF_ID  = 7733;
    static final int    ALARM_REQ = 7734;
    private static final String CHECK_URL = "{push_check_url}";
    private static final long   INTERVAL  = 60_000L; // 60 seconds

    @Override
    public void onReceive(Context ctx, Intent intent) {{
        String action = intent.getAction();
        // BOOT_COMPLETED -> alarm dobara schedule karo (phone restart ke baad bhi kaam kare)
        if (Intent.ACTION_BOOT_COMPLETED.equals(action)) {{
            schedule(ctx);
            return;
        }}
        // Normal poll alarm
        if (CHECK_URL.isEmpty()) return;
        final PendingResult pr = goAsync();
        new Thread(() -> {{
            try {{ doCheck(ctx); }} finally {{ pr.finish(); schedule(ctx); }}
        }}).start();
    }}

    private void doCheck(Context ctx) {{
        try {{
            java.net.URL url = new java.net.URL(CHECK_URL);
            java.net.HttpURLConnection c = (java.net.HttpURLConnection) url.openConnection();
            c.setConnectTimeout(10000); c.setReadTimeout(10000);
            java.io.InputStream is = c.getInputStream();
            java.util.Scanner sc = new java.util.Scanner(is, "UTF-8").useDelimiter("\\\\A");
            String body = sc.hasNext() ? sc.next() : "{{}}";
            is.close();
            org.json.JSONObject o   = new org.json.JSONObject(body);
            org.json.JSONObject msg = o.optJSONObject("message");
            if (msg == null) return;
            String id   = msg.optString("id", "");
            String text = msg.optString("text", "");
            if (id.isEmpty() || text.isEmpty()) return;
            SharedPreferences prefs = ctx.getSharedPreferences(PREF_FILE, Context.MODE_PRIVATE);
            String lastId = prefs.getString(PREF_ID, "");
            if (!id.equals(lastId)) {{
                prefs.edit().putString(PREF_ID, id).apply();
                showNotification(ctx, text);
            }}
        }} catch (Exception ignored) {{/* offline / server down — next cycle mein dobara try hoga */}}
    }}

    private void showNotification(Context ctx, String text) {{
        try {{
            NotificationManager nm =
                (NotificationManager) ctx.getSystemService(Context.NOTIFICATION_SERVICE);
            if (nm == null) return;

            // Android 13+ notification permission check
            if (Build.VERSION.SDK_INT >= 33 &&
                    ctx.checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS)
                    != android.content.pm.PackageManager.PERMISSION_GRANTED) return;

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {{
                NotificationChannel ch = new NotificationChannel(
                    CH_ID, "Notifications", NotificationManager.IMPORTANCE_HIGH);
                ch.setDescription("App notifications");
                nm.createNotificationChannel(ch);
            }}

            // Click par MainActivity khulega
            Intent openApp = new Intent(ctx, MainActivity.class);
            openApp.setFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TOP);
            int piFlags = (Build.VERSION.SDK_INT >= 23)
                ? PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT
                : PendingIntent.FLAG_UPDATE_CURRENT;
            PendingIntent pi = PendingIntent.getActivity(ctx, NOTIF_ID, openApp, piFlags);

            NotificationCompat.Builder b = new NotificationCompat.Builder(ctx, CH_ID)
                .setSmallIcon(android.R.drawable.ic_dialog_info)
                .setContentTitle(ctx.getString(R.string.app_name))
                .setContentText(text)
                .setStyle(new NotificationCompat.BigTextStyle().bigText(text))
                .setAutoCancel(true)
                .setPriority(NotificationCompat.PRIORITY_HIGH)
                .setContentIntent(pi);
            nm.notify(NOTIF_ID, b.build());
        }} catch (Exception ignored) {{}}
    }}

    /** AlarmManager se next check schedule karo (self-chaining). */
    static void schedule(Context ctx) {{
        try {{
            AlarmManager am = (AlarmManager) ctx.getSystemService(Context.ALARM_SERVICE);
            if (am == null) return;
            Intent i = new Intent(ctx, PushCheckReceiver.class);
            i.setAction(ACTION);
            int piFlags = (Build.VERSION.SDK_INT >= 23)
                ? PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT
                : PendingIntent.FLAG_UPDATE_CURRENT;
            PendingIntent pi = PendingIntent.getBroadcast(ctx, ALARM_REQ, i, piFlags);
            long when = System.currentTimeMillis() + INTERVAL;
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {{
                am.setExactAndAllowWhileIdle(AlarmManager.RTC_WAKEUP, when, pi);
            }} else {{
                am.setExact(AlarmManager.RTC_WAKEUP, when, pi);
            }}
        }} catch (Exception ignored) {{}}
    }}

    /** Alarm cancel karo (uninstall / app disabled hone par). */
    static void cancel(Context ctx) {{
        try {{
            AlarmManager am = (AlarmManager) ctx.getSystemService(Context.ALARM_SERVICE);
            if (am == null) return;
            Intent i = new Intent(ctx, PushCheckReceiver.class);
            i.setAction(ACTION);
            int piFlags = (Build.VERSION.SDK_INT >= 23)
                ? PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT
                : PendingIntent.FLAG_UPDATE_CURRENT;
            PendingIntent pi = PendingIntent.getBroadcast(ctx, ALARM_REQ, i, piFlags);
            am.cancel(pi);
        }} catch (Exception ignored) {{}}
    }}
}}
"""


def inject_push_feature(java_code, push_key, push_check_url):
    """Kisi bhi network (Unity/StartApp/AdMob/Appodeal/Yandex) ke generated
    MainActivity.java mein push feature inject karta hai:
    1. Fields add karta hai (PUSH_CHECK_URL, lastPushId nahi — SharedPrefs use hota hai)
    2. onCreate mein: background alarm start + foreground polling start +
       POST_NOTIFICATIONS permission non-blocking request
    3. End mein foreground polling + showNotification helper methods add karta hai.
    POST_NOTIFICATIONS kabhi bhi blocking gate mein nahi jaata — app bina
    permission ke bhi seedha khulta hai."""
    if not push_key:
        return java_code

    # Fields: PUSH_CHECK_URL constant only (SharedPreferences se last ID track hoti hai)
    field_anchor = "private final Handler handler = new Handler(Looper.getMainLooper());\n"
    push_fields = (f'    private static final String PUSH_CHECK_URL = "{push_check_url}";\n')
    if field_anchor in java_code:
        java_code = java_code.replace(field_anchor, field_anchor + push_fields, 1)

    # onCreate: setContentView ke baad alarm + foreground poll start + push permission request
    m = re.search(r'(setContentView\(R\.layout\.[A-Za-z0-9_]+\);\n)', java_code)
    if m:
        inject = ("        PushCheckReceiver.schedule(this);   // background alarm (app band ho tab bhi)\n"
                  "        startForegroundPushPolling();        // foreground fast poll\n"
                  "        requestPushPermissionIfNeeded();     // non-blocking (app waise bhi khul chuka)\n")
        java_code = java_code[:m.end()] + inject + java_code[m.end():]

    # Foreground helper methods class ke end mein
    stripped = java_code.rstrip()
    if stripped.endswith("}"):
        java_code = stripped[:-1] + _push_foreground_methods_java() + "\n}\n"
    return java_code


def inject_offline_resilience(java_code):
    """WebView (URL-based content) ko network band hone par bhi jitna ho sake
    utna 'offline chalne layak' banata hai — jab internet na ho to WebView
    apne pehle se cache kiye hue pages se load karta hai (blank/error screen
    ki jagah). Raw-HTML content (assets/index.html) already 100% offline hai
    (ye pehle se app.py mein handled hai), isliye ye sirf URL-mode ke liye hai."""
    cache_line = (
        "        ws.setCacheMode(isNetworkAvailable() ? WebSettings.LOAD_DEFAULT "
        ": WebSettings.LOAD_CACHE_ELSE_NETWORK);\n"
    )
    anchor = "ws.setCacheMode(WebSettings.LOAD_DEFAULT);\n"
    if anchor in java_code:
        java_code = java_code.replace(anchor, cache_line.lstrip(), 1)
    else:
        # Kuch generators (jaise StartApp) explicit CacheMode set hi nahi karte
        # (WebView default use hota tha) — is common anchor ke baad daal do.
        fallback_anchor = "ws.setJavaScriptCanOpenWindowsAutomatically(true);\n"
        if fallback_anchor not in java_code:
            return java_code
        java_code = java_code.replace(fallback_anchor, fallback_anchor + cache_line, 1)

    # isNetworkAvailable() helper + ConnectivityManager import add karo
    if "private boolean isNetworkAvailable()" not in java_code:
        import_anchor = "import android.os.Looper;\n"
        extra_imports = ("import android.net.ConnectivityManager;\n"
                          "import android.net.NetworkCapabilities;\n")
        if import_anchor in java_code:
            java_code = java_code.replace(import_anchor, import_anchor + extra_imports, 1)

        helper = """
    private boolean isNetworkAvailable() {
        try {
            ConnectivityManager cm = (ConnectivityManager) getSystemService(CONNECTIVITY_SERVICE);
            if (cm == null) return true;
            android.net.Network n = cm.getActiveNetwork();
            if (n == null) return false;
            NetworkCapabilities caps = cm.getNetworkCapabilities(n);
            return caps != null && (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
                    || caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)
                    || caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET));
        } catch (Exception e) { return true; }
    }
"""
        stripped = java_code.rstrip()
        if stripped.endswith("}"):
            java_code = stripped[:-1] + helper + "\n}\n"
    return java_code


def make_permissions_guide(app_name, pkg, resolved_perms, enable_push=False,
                            push_send_url="", push_check_url=""):
    """Build ke baad user ko download hone waali .txt guide — kaunsi permissions
    add hui hain, in ka HTML/app ke andar kya matlab/setup hai, aur (agar ON hai)
    push notification API kaise use karni hai."""
    lines = []
    lines.append(f"App: {app_name}")
    lines.append(f"Package: {pkg}")
    lines.append("")
    lines.append("=== PERMISSIONS SETUP GUIDE ===")
    lines.append("")
    if resolved_perms:
        lines.append("Ye permissions AndroidManifest.xml mein add ho chuki hain, aur app khulte hi")
        lines.append("user se allow karwayi jaayengi (jab tak allow nahi karega, app aage nahi badhega):")
        lines.append("")
        by_group = {}
        for p in resolved_perms:
            by_group.setdefault(p["group"], []).append(p)
        for group, perms in by_group.items():
            lines.append(f"[{group}]")
            for p in perms:
                lines.append(f"  - {p['label']}  ({p['name']})")
            lines.append("")
        lines.append("HTML/website side setup:")
        lines.append("  - Camera/Microphone: aapki website mein agar getUserMedia() (camera/mic ke")
        lines.append("    liye JS API) use ho raha hai, to WebView mein permission allow hote hi wo")
        lines.append("    khud kaam karega — HTML mein kuch extra add karne ki zaroorat nahi.")
        lines.append("  - Location: website ka navigator.geolocation bhi automatically kaam karega")
        lines.append("    jab tak Location permission allow ho chuki ho.")
        lines.append("  - Storage/Contacts/SMS/Call jaisi permissions seedhe HTML/JS se access nahi")
        lines.append("    hoti (browser security) — inka use sirf app ke native (Java) side se hota")
        lines.append("    hai, isliye inhe sirf tab select karo jab custom native feature chahiye ho.")
    else:
        lines.append("Is build mein koi extra runtime permission select nahi ki gayi thi.")
    lines.append("")
    if enable_push:
        lines.append("=== PUSH NOTIFICATION / BROADCAST MESSAGE API ===")
        lines.append("")
        lines.append("Is app mein push notification ON hai. Jitne bhi phone mein ye app installed")
        lines.append("hai, unhe ek saath message bhejne ke liye niche wala link kisi bhi browser")
        lines.append("mein khol do (ya curl/Postman se GET/POST karo) — end mein apna message likh do:")
        lines.append("")
        lines.append(f"  {push_send_url}/YourMessageHere")
        lines.append("")
        lines.append("Example — 'Naya update aa gaya' bhejne ke liye:")
        lines.append(f"  {push_send_url}/Naya%20update%20aa%20gaya")
        lines.append("")
        lines.append("(?msg=... query param se bhi bhej sakte ho, ya POST body mein {\"message\":\"...\"} )")
        lines.append("App har ~20-25 second mein background mein check karta hai aur naya message")
        lines.append("aane par phone ke notification tray mein turant dikha deta hai.")
        lines.append("Ye Firebase Realtime Database mein save hota hai, isliye Render server restart")
        lines.append("ho bhi jaaye to ye API/link kabhi band nahi hota.")
    lines.append("")
    return "\n".join(lines)


def resolve_permissions(ids):
    """Frontend se aayi permission id list ko catalog ke against validate/resolve karo.
    Unknown ids silently ignore ho jaate hain (koi crash nahi) — sirf valid wahi jo
    PERMISSIONS catalog mein maujood hain, duplicate bhi hata di jaati hain."""
    seen, out = set(), []
    for pid in (ids or []):
        p = PERMISSIONS_BY_ID.get(str(pid).strip())
        if p and p["id"] not in seen:
            seen.add(p["id"])
            out.append(p)
    return out

def gh(method, path, body=None):
    url  = f"https://api.github.com{path}"
    data = json.dumps(body).encode() if body else None
    req  = urllib.request.Request(url, data=data, method=method)
    req.add_header("Authorization", f"token {GITHUB_TOKEN}")
    req.add_header("Accept", "application/vnd.github+json")
    req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=25) as r:
            return json.loads(r.read()), r.status
    except urllib.error.HTTPError as e:
        try:
            return json.loads(e.read()), e.code
        except Exception:
            return {"message": f"GitHub returned status {e.code}"}, e.code
    except urllib.error.URLError as e:
        return {"message": f"GitHub tak connect nahi ho paya: {e.reason}"}, 502
    except Exception as e:
        return {"message": f"GitHub request error: {e}"}, 502

def b64(t): return base64.b64encode(t.encode()).decode()
def sanitize(n): return re.sub(r'[^a-zA-Z0-9_\-]', '_', n)
def valid_pkg(p): return bool(p and PKG_RE.match(p))

# ── Force-update registry ────────────────────────────────────────────────────
# package_name -> {"version": int, "update_url": str, "app_name": str}
# Same package name se dobara build karne par version apne aap +1 ho jaata hai,
# aur purane build ke andar laga hua checkForUpdate() is registry ko check karke
# force-update popup dikhata hai. File pe save hota hai taaki server restart hone
# par bhi (jab tak disk zinda hai) versions yaad rahein.
REGISTRY_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "app_registry.json")

def load_registry():
    # Pehle Firebase se try karo (asli persistent source) — na mile to local file.
    fb_data = fb_get("server/app_registry")
    if isinstance(fb_data, dict) and fb_data:
        return fb_data
    try:
        with open(REGISTRY_FILE, "r") as f:
            return json.load(f)
    except Exception:
        return {}

def save_registry(reg):
    try:
        with open(REGISTRY_FILE, "w") as f:
            json.dump(reg, f)
    except Exception:
        pass
    fb_set("server/app_registry", reg)  # Firebase pe bhi likho — restart-proof

APP_REGISTRY = load_registry()

# ── Custom Ad API sessions — Firebase-backed (Render restart ke baad bhi zinda) ──
def get_ad_session(api_key):
    s = AD_SESSIONS.get(api_key)
    if s:
        return s
    s = fb_get(f"server/ad_sessions/{api_key}")
    if s:
        AD_SESSIONS[api_key] = s  # local cache mein bhi rakh lo
    return s

def save_ad_session(api_key, data):
    AD_SESSIONS[api_key] = data
    fb_set(f"server/ad_sessions/{api_key}", data)

# ── Push Notification / Broadcast messages — Firebase-backed ────────────────
# Har app ka apna push channel uske package name se identify hota hai. Koi bhi
# is URL pe GET/POST karke us package waali sab installed apps ko ek message
# bhej sakta hai — app har ~20-25 second mein poll karke naya message dikhata hai.
def push_send(push_key, text):
    entry = {"id": uuid.uuid4().hex[:12], "text": text[:500], "ts": int(time.time())}
    fb_set(f"server/push/{push_key}", entry)
    return entry

def push_get(push_key):
    return fb_get(f"server/push/{push_key}") or {}

def create_blob(content_bytes):
    """Binary file (PNG icon) GitHub pe push karne ke liye alag se blob banana
    padta hai — tree API ka plain 'content' sirf UTF-8 text ke liye kaam karta hai."""
    body = {"content": base64.b64encode(content_bytes).decode(), "encoding": "base64"}
    resp, status = gh("POST", f"/repos/{GITHUB_OWNER}/{GITHUB_REPO}/git/blobs", body)
    if status not in (200, 201):
        return None
    return resp["sha"]

# App launcher icon ke liye standard Android density buckets
ICON_SIZES = {"mipmap-mdpi": 48, "mipmap-hdpi": 72, "mipmap-xhdpi": 96,
              "mipmap-xxhdpi": 144, "mipmap-xxxhdpi": 192}

def fetch_icon_bytes(icon_url, fallback_site_url=None):
    """icon_url se image fetch karo; agar nahi diya to website ka favicon.ico
    try karo (jab content_type == url ho). Fail hone par None."""
    candidates = []
    if icon_url:
        candidates.append(icon_url)
    elif fallback_site_url:
        m = re.match(r'^(https?://[^/]+)', fallback_site_url)
        if m:
            candidates.append(m.group(1) + "/favicon.ico")
    for url in candidates:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
            with urllib.request.urlopen(req, timeout=10) as r:
                return r.read()
        except Exception:
            continue
    return None

def build_icon_files(icon_bytes):
    """Icon bytes ko har density ke liye resize karke {path: png_bytes} dict banao."""
    try:
        img = Image.open(io.BytesIO(icon_bytes)).convert("RGBA")
    except Exception:
        return None
    files = {}
    for folder, size in ICON_SIZES.items():
        resized = img.resize((size, size), Image.LANCZOS)
        buf = io.BytesIO()
        resized.save(buf, format="PNG")
        png_bytes = buf.getvalue()
        files[f"app/src/main/res/{folder}/ic_launcher.png"] = png_bytes
        files[f"app/src/main/res/{folder}/ic_launcher_round.png"] = png_bytes
    return files

# ══════════════════════════════════════════════════════════════════════════════
#  ANDROID FILE GENERATORS
# ══════════════════════════════════════════════════════════════════════════════

def make_main_activity_unity(pkg, unity_id, content_type, content_value,
                              has_rewarded, has_interstitial, auto_show, test_mode,
                              permissions=None, host="", app_version=1):
    dangerous_names = [p["name"] for p in (permissions or []) if p["dangerous"]]
    perm_imports = _perm_gate_imports()
    perm_fields  = _perm_gate_fields(dangerous_names)
    perm_gate    = _perm_gate_oncreate_block()
    perm_methods = _perm_gate_methods()
    origin_host  = _origin_host_java(content_type, content_value)
    ext_link_method = _external_link_method()
    update_check_call   = "        checkForUpdate();\n" if host else ""
    update_check_method = _update_check_method(pkg, host, app_version)

    if content_type == "url":
        load_line = f'webView.loadUrl("{content_value}");'
    else:
        # HTML content ab app ke assets/index.html ke roop mein rakha jaata hai
        # aur file:///android_asset/ se load hota hai — isse app PURI TARAH
        # OFFLINE chalta hai (pehle loadDataWithBaseURL() string ke andar hota
        # tha, jo kai devices/WebView versions par bina internet ke bilkul load
        # hi nahi hota tha — ye hi wo "sirf data se chalta hai" wala bug tha).
        load_line = 'webView.loadUrl("file:///android_asset/index.html");'

    r_place = '"Rewarded_Android"'     if has_rewarded     else 'null'
    i_place = '"Interstitial_Android"' if has_interstitial else 'null'
    # User ki spec: Auto-Show OFF = ads ka koi UI hi nahi (button bhi nahi, auto-trigger bhi nahi).
    # Auto-Show ON = app open hote hi ad khud show ho JAAYE, aur buttons bhi dikhein taaki
    # dobara manually trigger kiya ja sake.
    r_vis   = "View.VISIBLE" if (has_rewarded     and auto_show) else "View.GONE"
    i_vis   = "View.VISIBLE" if (has_interstitial and auto_show) else "View.GONE"
    auto_j  = "true" if auto_show  else "false"
    test_j  = "true" if test_mode  else "false"

    return f"""package {pkg};

import android.app.Activity;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.util.Log;
import android.view.View;
import android.webkit.JavascriptInterface;
import android.webkit.WebChromeClient;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.Button;
import android.widget.Toast;
import com.unity3d.ads.IUnityAdsInitializationListener;
import com.unity3d.ads.IUnityAdsLoadListener;
import com.unity3d.ads.IUnityAdsShowListener;
import com.unity3d.ads.UnityAds;
import com.unity3d.ads.UnityAdsShowOptions;
{perm_imports}
public class MainActivity extends Activity implements IUnityAdsInitializationListener {{

    private static final String TAG              = "UnityAdsApp";
    private static final String ORIGINAL_HOST     = {origin_host};
    private static final String UNITY_GAME_ID   = "{unity_id}";
    private static final boolean TEST_MODE       = {test_j};
    private static final String REWARDED         = {r_place};
    private static final String INTERSTITIAL     = {i_place};
    private static final boolean AUTO_SHOW       = {auto_j};
    private static final int RETRY_MS            = 2000;
    private static final int FAST_RETRY_MS       = 600;

    private WebView webView;
    private Button  btnRewarded, btnInterstitial;
    private View    loadingOverlay, errorOverlay;
    private boolean rewardedReady = false, interstitialReady = false, sdkReady = false;
    private boolean loadingR = false, loadingI = false;
    private boolean pendingR = false, pendingI = false;
    private boolean autoFired = false;
    private int     autoAttempts = 0;
    private final Handler handler = new Handler(Looper.getMainLooper());
{perm_fields}
    @Override
    protected void onCreate(Bundle savedInstanceState) {{
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main);
{update_check_call}{perm_gate}
        webView         = findViewById(R.id.webView);
        btnRewarded     = findViewById(R.id.btnRewarded);
        btnInterstitial = findViewById(R.id.btnInterstitial);
        loadingOverlay  = findViewById(R.id.loadingOverlay);
        errorOverlay    = findViewById(R.id.errorOverlay);
        Button btnRetry = findViewById(R.id.btnRetry);
        btnRetry.setOnClickListener(v -> {{
            errorOverlay.setVisibility(View.GONE);
            loadingOverlay.setVisibility(View.VISIBLE);
            webView.reload();
        }});

        WebSettings ws = webView.getSettings();
        ws.setJavaScriptEnabled(true);
        ws.setDomStorageEnabled(true);
        ws.setLoadWithOverviewMode(true);
        ws.setUseWideViewPort(true);
        ws.setCacheMode(WebSettings.LOAD_DEFAULT);
        ws.setSupportMultipleWindows(true);
        ws.setJavaScriptCanOpenWindowsAutomatically(true);

        // JS Bridge: window.NativeAds.showRewarded() / showInterstitial()
        webView.addJavascriptInterface(new AdBridge(), "NativeAds");

        // URL Bridge: <a href="ads://show_rewarded"> or <a href="ads://show_interstitial">
        webView.setWebViewClient(new WebViewClient() {{
            @Override
            public boolean shouldOverrideUrlLoading(WebView v, String url) {{
                if (url.startsWith("ads://show_rewarded"))    {{ triggerRewarded();     return true; }}
                if (url.startsWith("ads://show_interstitial")){{ triggerInterstitial(); return true; }}
                return openExternalIfNeeded(url);
            }}
            @Override
            public void onPageStarted(WebView v, String url, android.graphics.Bitmap favicon) {{
                errorOverlay.setVisibility(View.GONE);
                loadingOverlay.setVisibility(View.VISIBLE);
            }}
            @Override
            public void onPageFinished(WebView v, String url) {{
                loadingOverlay.setVisibility(View.GONE);
            }}
            @Override
            public void onReceivedError(WebView v, android.webkit.WebResourceRequest req,
                    android.webkit.WebResourceError err) {{
                if (req.isForMainFrame()) {{
                    loadingOverlay.setVisibility(View.GONE);
                    errorOverlay.setVisibility(View.VISIBLE);
                }}
            }}
        }});

        webView.setWebChromeClient(new WebChromeClient() {{
            @Override
            public boolean onCreateWindow(WebView view, boolean isDialog,
                    boolean isUserGesture, android.os.Message resultMsg) {{
                WebView.HitTestResult r = view.getHitTestResult();
                String u = r != null ? r.getExtra() : null;
                if (u != null) {{
                    if (!openExternalIfNeeded(u)) view.loadUrl(u);
                }}
                return false;
            }}
        }});

        {load_line}

        btnRewarded.setVisibility({r_vis});
        btnInterstitial.setVisibility({i_vis});

        // Init Unity Ads immediately
        UnityAds.initialize(this, UNITY_GAME_ID, TEST_MODE, this);

        // 12s timeout warning
        handler.postDelayed(() -> {{
            if (!sdkReady) Toast.makeText(this,
                "Ads SDK ready nahi — Game ID/internet check karo", Toast.LENGTH_LONG).show();
        }}, 12000);

        btnRewarded.setOnClickListener(v -> {{
            if (!sdkReady) {{ Toast.makeText(this,"SDK init ho raha...",Toast.LENGTH_SHORT).show(); return; }}
            if (rewardedReady) showRewarded();
            else {{ pendingR = true; Toast.makeText(this,"Loading, abhi aata hai...",Toast.LENGTH_SHORT).show(); loadRewarded(); }}
        }});

        btnInterstitial.setOnClickListener(v -> {{
            if (!sdkReady) {{ Toast.makeText(this,"SDK init ho raha...",Toast.LENGTH_SHORT).show(); return; }}
            if (interstitialReady) showInterstitial();
            else {{ pendingI = true; Toast.makeText(this,"Loading, abhi aata hai...",Toast.LENGTH_SHORT).show(); loadInterstitial(); }}
        }});
    }}

    @Override
    public void onInitializationComplete() {{
        sdkReady = true;
        if (REWARDED != null)     loadRewarded();
        if (INTERSTITIAL != null) loadInterstitial();
        if (AUTO_SHOW) maybeAutoShow();
    }}

    @Override
    public void onInitializationFailed(UnityAds.UnityAdsInitializationError e, String m) {{
        Log.e(TAG, "Init failed: " + e + " " + m);
        handler.postDelayed(() -> UnityAds.initialize(this, UNITY_GAME_ID, TEST_MODE, this), RETRY_MS);
    }}

    private void maybeAutoShow() {{
        if (autoFired || autoAttempts++ > 20) return;
        boolean rOk = REWARDED == null     || rewardedReady;
        boolean iOk = INTERSTITIAL == null || interstitialReady;
        if (!rOk || !iOk) {{ handler.postDelayed(this::maybeAutoShow, 800); return; }}
        autoFired = true;
        if (REWARDED != null) {{
            showRewarded();
            if (INTERSTITIAL != null) handler.postDelayed(this::showInterstitial, 4000);
        }} else if (INTERSTITIAL != null) showInterstitial();
    }}

    private void triggerRewarded()     {{ runOnUiThread(() -> {{ if (rewardedReady)     showRewarded();     else {{ pendingR = true; loadRewarded(); }} }}); }}
    private void triggerInterstitial() {{ runOnUiThread(() -> {{ if (interstitialReady) showInterstitial(); else {{ pendingI = true; loadInterstitial(); }} }}); }}

    // Native → WebView event bridge. Jis bhi website/app ke andar ye WebView chal
    // raha hai, wahan ka JS `window.onNativeAdEvent(event, adType)` define karke
    // ye events sun sakta hai: "loaded", "shown", "rewarded", "closed", "failed".
    // Security: ye SIRF real Unity Ads SDK callback (onUnityAdsShowComplete ==
    // COMPLETED) se hi fire hota hai — webpage ka JS khud ye event trigger nahi
    // kar sakta, isliye "rewarded" event fake/scam nahi kiya ja sakta.
    private void fireWebEvent(String event, String adType) {{
        final String js = "javascript:(window.onNativeAdEvent&&window.onNativeAdEvent('" + event + "','" + adType + "'))";
        runOnUiThread(() -> {{ if (webView != null) webView.evaluateJavascript(js, null); }});
    }}

    private class AdBridge {{
        @JavascriptInterface public void showRewarded()     {{ triggerRewarded(); }}
        @JavascriptInterface public void showInterstitial() {{ triggerInterstitial(); }}
    }}

    private void loadRewarded() {{
        if (REWARDED == null || !sdkReady || loadingR) return;
        loadingR = true;
        UnityAds.load(REWARDED, new IUnityAdsLoadListener() {{
            public void onUnityAdsAdLoaded(String p)    {{ loadingR=false; rewardedReady=true; fireWebEvent("loaded","rewarded"); if(pendingR){{pendingR=false;showRewarded();}} }}
            public void onUnityAdsFailedToLoad(String p, UnityAds.UnityAdsLoadError e, String m) {{
                loadingR=false; rewardedReady=false;
                fireWebEvent("failed","rewarded");
                handler.postDelayed(()->loadRewarded(), pendingR?FAST_RETRY_MS:RETRY_MS);
            }}
        }});
    }}

    private void loadInterstitial() {{
        if (INTERSTITIAL == null || !sdkReady || loadingI) return;
        loadingI = true;
        UnityAds.load(INTERSTITIAL, new IUnityAdsLoadListener() {{
            public void onUnityAdsAdLoaded(String p)    {{ loadingI=false; interstitialReady=true; fireWebEvent("loaded","interstitial"); if(pendingI){{pendingI=false;showInterstitial();}} }}
            public void onUnityAdsFailedToLoad(String p, UnityAds.UnityAdsLoadError e, String m) {{
                loadingI=false; interstitialReady=false;
                fireWebEvent("failed","interstitial");
                handler.postDelayed(()->loadInterstitial(), pendingI?FAST_RETRY_MS:RETRY_MS);
            }}
        }});
    }}

    private void showRewarded() {{
        rewardedReady = false;
        UnityAds.show(this, REWARDED, new UnityAdsShowOptions(), new IUnityAdsShowListener() {{
            public void onUnityAdsShowFailure(String p,UnityAds.UnityAdsShowError e,String m) {{ fireWebEvent("failed","rewarded"); loadRewarded(); }}
            public void onUnityAdsShowStart(String p)  {{ fireWebEvent("shown","rewarded"); }}
            public void onUnityAdsShowClick(String p)  {{}}
            public void onUnityAdsShowComplete(String p,UnityAds.UnityAdsShowCompletionState s) {{
                if(s==UnityAds.UnityAdsShowCompletionState.COMPLETED) {{
                    Toast.makeText(MainActivity.this,"🎁 Reward mila!",Toast.LENGTH_SHORT).show();
                    fireWebEvent("rewarded","rewarded");   // pura ad dekha — reward yahi se real hai
                }} else {{
                    fireWebEvent("closed","rewarded");     // beech me cut kiya — koi reward nahi
                }}
                loadRewarded();
            }}
        }});
    }}

    private void showInterstitial() {{
        interstitialReady = false;
        UnityAds.show(this, INTERSTITIAL, new UnityAdsShowOptions(), new IUnityAdsShowListener() {{
            public void onUnityAdsShowFailure(String p,UnityAds.UnityAdsShowError e,String m) {{ fireWebEvent("failed","interstitial"); loadInterstitial(); }}
            public void onUnityAdsShowStart(String p)  {{ fireWebEvent("shown","interstitial"); }}
            public void onUnityAdsShowClick(String p)  {{}}
            public void onUnityAdsShowComplete(String p,UnityAds.UnityAdsShowCompletionState s) {{ fireWebEvent("closed","interstitial"); loadInterstitial(); }}
        }});
    }}

    @Override protected void onResume() {{
        super.onResume();
        if (sdkReady) {{ if(!rewardedReady) loadRewarded(); if(!interstitialReady) loadInterstitial(); }}
    }}
    @Override protected void onDestroy() {{ handler.removeCallbacksAndMessages(null); super.onDestroy(); }}
    @Override public void onBackPressed() {{ if(webView.canGoBack()) webView.goBack(); else super.onBackPressed(); }}
{ext_link_method}{perm_methods}{update_check_method}}}
"""


def make_main_activity_startapp(pkg, startapp_id, content_type, content_value,
                                 has_banner, has_interstitial, has_rewarded, auto_show,
                                 test_mode=False, permissions=None, host="", app_version=1):
    dangerous_names = [p["name"] for p in (permissions or []) if p["dangerous"]]
    perm_imports = _perm_gate_imports()
    perm_fields  = _perm_gate_fields(dangerous_names)
    perm_gate    = _perm_gate_oncreate_block()
    perm_methods = _perm_gate_methods()
    origin_host  = _origin_host_java(content_type, content_value)
    ext_link_method = _external_link_method()
    update_check_call   = "        checkForUpdate();\n" if host else ""
    update_check_method = _update_check_method(pkg, host, app_version)

    if content_type == "url":
        load_line = f'webView.loadUrl("{content_value}");'
    else:
        # HTML content ab app ke assets/index.html ke roop mein rakha jaata hai
        # aur file:///android_asset/ se load hota hai — isse app PURI TARAH
        # OFFLINE chalta hai (pehle loadDataWithBaseURL() string ke andar hota
        # tha, jo kai devices/WebView versions par bina internet ke bilkul load
        # hi nahi hota tha — ye hi wo "sirf data se chalta hai" wala bug tha).
        load_line = 'webView.loadUrl("file:///android_asset/index.html");'

    test_j = "true" if test_mode else "false"

    banner_code = ""
    if has_banner:
        banner_code = """
        // StartApp Banner
        Banner startAppBanner = new Banner(this);
        bannerLayout.addView(startAppBanner);"""

    interstitial_code = ""
    if has_interstitial:
        interstitial_code = """
        // StartApp Interstitial preload
        interstitialAd = new StartAppAd(this);
        interstitialAd.loadAd();"""

    rewarded_code = ""
    if has_rewarded:
        rewarded_code = """
        // StartApp Rewarded Video preload
        loadRewarded();"""

    auto_code = ""
    if auto_show and has_interstitial:
        auto_code = """
        // Auto show on open
        handler.postDelayed(() -> {
            if (interstitialAd != null) interstitialAd.showAd();
        }, 2000);"""
    # Note: Rewarded ad app-open pe khud-ba-khud force nahi karte (ye ad network
    # policy ke against hai aur bad UX hai) — user button dabaye tabhi rewarded chale.
    # Interstitial hi auto-show hota hai jab Auto-Show ON ho.

    # User ki spec: Auto-Show OFF = ads ka koi UI hi nahi (button bhi nahi).
    # Auto-Show ON = app open pe interstitial khud show ho, aur dono buttons
    # bhi dikhein taaki dobara manually trigger kiya ja sake.
    r_vis = "View.VISIBLE" if (has_rewarded     and auto_show) else "View.GONE"
    i_vis = "View.VISIBLE" if (has_interstitial and auto_show) else "View.GONE"

    return f"""package {pkg};

import android.app.Activity;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.view.View;
import android.webkit.JavascriptInterface;
import android.webkit.WebChromeClient;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.Button;
import android.widget.FrameLayout;
import android.widget.Toast;
import android.util.Log;
import com.startapp.sdk.adsbase.Ad;
import com.startapp.sdk.adsbase.StartAppAd;
import com.startapp.sdk.adsbase.StartAppSDK;
import com.startapp.sdk.adsbase.adlisteners.AdEventListener;
import com.startapp.sdk.adsbase.adlisteners.VideoListener;
import com.startapp.sdk.ads.banner.Banner;
{perm_imports}
public class MainActivity extends Activity {{

    private static final String APP_ID    = "{startapp_id}";
    private static final boolean TEST_MODE = {test_j};
    private static final String TAG    = "StartAppAds";
    private static final String ORIGINAL_HOST = {origin_host};
    private static final int RETRY_MS  = 2000;
    private static final int RETRY_MS_MAX = 20000;
    private int rewardedRetryMs = RETRY_MS;

    private WebView webView;
    private FrameLayout bannerLayout;
    private Button btnRewarded, btnInterstitial;
    private View loadingOverlay, errorOverlay;
    private StartAppAd interstitialAd;
    private StartAppAd rewardedAd;
    private final Handler handler = new Handler(Looper.getMainLooper());
{perm_fields}
    @Override
    protected void onCreate(Bundle savedInstanceState) {{
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main_startapp);
{update_check_call}{perm_gate}
        webView         = findViewById(R.id.webView);
        bannerLayout    = findViewById(R.id.bannerLayout);
        btnRewarded     = findViewById(R.id.btnRewarded);
        btnInterstitial = findViewById(R.id.btnInterstitial);
        loadingOverlay  = findViewById(R.id.loadingOverlay);
        errorOverlay    = findViewById(R.id.errorOverlay);
        Button btnRetry = findViewById(R.id.btnRetry);
        btnRetry.setOnClickListener(v -> {{
            errorOverlay.setVisibility(View.GONE);
            loadingOverlay.setVisibility(View.VISIBLE);
            webView.reload();
        }});

        WebSettings ws = webView.getSettings();
        ws.setJavaScriptEnabled(true);
        ws.setDomStorageEnabled(true);
        ws.setLoadWithOverviewMode(true);
        ws.setUseWideViewPort(true);
        ws.setSupportMultipleWindows(true);
        ws.setJavaScriptCanOpenWindowsAutomatically(true);

        // JS Bridge: window.NativeAds.showRewarded() / showInterstitial()
        webView.addJavascriptInterface(new AdBridge(), "NativeAds");

        // URL Bridge: <a href="ads://show_rewarded"> or <a href="ads://show_interstitial">
        webView.setWebViewClient(new WebViewClient() {{
            @Override
            public boolean shouldOverrideUrlLoading(WebView v, String url) {{
                if (url.startsWith("ads://show_rewarded"))     {{ showRewarded();     return true; }}
                if (url.startsWith("ads://show_interstitial")) {{ showInterstitial(); return true; }}
                return openExternalIfNeeded(url);
            }}
            @Override
            public void onPageStarted(WebView v, String url, android.graphics.Bitmap favicon) {{
                errorOverlay.setVisibility(View.GONE);
                loadingOverlay.setVisibility(View.VISIBLE);
            }}
            @Override
            public void onPageFinished(WebView v, String url) {{
                loadingOverlay.setVisibility(View.GONE);
            }}
            @Override
            public void onReceivedError(WebView v, android.webkit.WebResourceRequest req,
                    android.webkit.WebResourceError err) {{
                if (req.isForMainFrame()) {{
                    loadingOverlay.setVisibility(View.GONE);
                    errorOverlay.setVisibility(View.VISIBLE);
                }}
            }}
        }});
        webView.setWebChromeClient(new WebChromeClient() {{
            @Override
            public boolean onCreateWindow(WebView view, boolean isDialog,
                    boolean isUserGesture, android.os.Message resultMsg) {{
                WebView.HitTestResult r = view.getHitTestResult();
                String u = r != null ? r.getExtra() : null;
                if (u != null) {{
                    if (!openExternalIfNeeded(u)) view.loadUrl(u);
                }}
                return false;
            }}
        }});
        {load_line}

        // Test mode ON hone par hamesha test ad milta hai (real App ID pe bhi) —
        // rewarded video ka "no fill" issue aksar isi wajah se hota hai jab
        // App ID naya ho ya rewarded zone dashboard pe activate na ho.
        StartAppSDK.setTestAdsEnabled(TEST_MODE);
        StartAppSDK.init(this, APP_ID, false);
        {banner_code}
        {interstitial_code}
        {rewarded_code}
        {auto_code}

        if (btnRewarded != null) {{
            btnRewarded.setVisibility({r_vis});
            btnRewarded.setOnClickListener(v -> showRewarded());
        }}
        if (btnInterstitial != null) {{
            btnInterstitial.setVisibility({i_vis});
            btnInterstitial.setOnClickListener(v -> showInterstitial());
        }}
    }}

    private void showInterstitial() {{
        if (interstitialAd != null && interstitialAd.isReady()) {{
            interstitialAd.showAd();
            fireWebEvent("shown", "interstitial");
            interstitialAd.loadAd();
        }} else {{
            Toast.makeText(this, "Ad load ho raha hai, ek pal ruko...", Toast.LENGTH_SHORT).show();
        }}
    }}

    // Native → WebView event bridge. Jis bhi website/app ke andar ye WebView chal
    // raha hai, wahan ka JS `window.onNativeAdEvent(event, adType)` define karke
    // ye events sun sakta hai: "loaded", "shown", "rewarded", "failed".
    // Security: "rewarded" SIRF StartApp SDK ke apne VideoListener.onVideoCompleted()
    // se hi fire hota hai (matlab user ne pura video dekha, SDK ne khud confirm
    // kiya) — webpage ka JS ye event khud trigger nahi kar sakta, isliye reward
    // fake/scam nahi kiya ja sakta.
    private void fireWebEvent(String event, String adType) {{
        final String js = "javascript:(window.onNativeAdEvent&&window.onNativeAdEvent('" + event + "','" + adType + "'))";
        runOnUiThread(() -> {{ if (webView != null) webView.evaluateJavascript(js, null); }});
    }}

    private boolean loadingRewarded = false;

    private void loadRewarded() {{
        if (loadingRewarded) return;
        loadingRewarded = true;
        if (rewardedAd == null) {{
            rewardedAd = new StartAppAd(this);
            rewardedAd.setVideoListener(new VideoListener() {{
                @Override public void onVideoCompleted() {{
                    runOnUiThread(() -> {{
                        Toast.makeText(MainActivity.this,
                            "🎁 Reward mila!", Toast.LENGTH_SHORT).show();
                        fireWebEvent("rewarded", "rewarded"); // pura video dekha — reward yahi se real hai
                    }});
                }}
            }});
        }}
        rewardedAd.loadAd(StartAppAd.AdMode.REWARDED_VIDEO, new AdEventListener() {{
            @Override public void onReceiveAd(Ad ad) {{
                loadingRewarded = false;
                rewardedRetryMs = RETRY_MS; // success par backoff reset
                fireWebEvent("loaded", "rewarded");
                Log.d(TAG, "Rewarded ad ready");
            }}
            @Override public void onFailedToReceiveAd(Ad ad) {{
                loadingRewarded = false;
                fireWebEvent("failed", "rewarded");
                // NOTE: ye "no fill" almost hamesha SDK/code ka bug nahi hota — Start.io
                // dashboard pe rewarded video zone approve/active hona chahiye, aur
                // rewarded ka fill rate banner/interstitial se hamesha kam hota hai
                // (naye App ID pe pehle 24-48h fill bahut kam ya zero mil sakta hai).
                Log.e(TAG, "Rewarded ad load FAILED — no fill ya App ID/zone dashboard pe active nahi hai");
                handler.postDelayed(() -> loadRewarded(), rewardedRetryMs);
                rewardedRetryMs = Math.min(rewardedRetryMs * 2, RETRY_MS_MAX); // exponential backoff
            }}
        }});
    }}

    // .isReady() SDK se seedha poochte hain — interstitial ke jaisa reliable pattern,
    // ek manually-tracked boolean pe depend nahi karte jo callback miss hone par stuck reh sakta tha.
    private void showRewarded() {{
        if (rewardedAd != null && rewardedAd.isReady()) {{
            rewardedAd.showAd();
            fireWebEvent("shown", "rewarded");
            // StartApp docs: ek rewarded instance sirf ek baar dikhaya ja sakta hai —
            // dobara showAd() call karne se woh silently fail/no-op ho jaata hai.
            // Isliye instance ko null kar ke loadRewarded() se fresh StartAppAd banate hain.
            rewardedAd = null;
            handler.postDelayed(() -> loadRewarded(), 500);
        }} else {{
            Toast.makeText(this, "Ad load ho raha hai, ek pal ruko...", Toast.LENGTH_SHORT).show();
            loadRewarded();
        }}
    }}

    private class AdBridge {{
        @JavascriptInterface public void showRewarded()     {{ runOnUiThread(MainActivity.this::showRewarded); }}
        @JavascriptInterface public void showInterstitial() {{ runOnUiThread(MainActivity.this::showInterstitial); }}
    }}

    @Override protected void onResume() {{
        super.onResume();
        if (interstitialAd != null) interstitialAd.loadAd();
        if (rewardedAd != null && !rewardedAd.isReady()) loadRewarded();
    }}
    @Override protected void onDestroy() {{
        handler.removeCallbacksAndMessages(null);
        super.onDestroy();
    }}
    @Override public void onBackPressed() {{
        if (webView.canGoBack()) webView.goBack(); else super.onBackPressed();
    }}
{ext_link_method}{perm_methods}{update_check_method}}}
"""


# Google ke official TEST ad unit IDs — kisi bhi real AdMob account pe bina
# maange 100% fill hoti hain. Test Mode ON hone par inhi ko use karte hain
# (chahe user ne apni real IDs di ho) — taaki demo/testing kabhi bhi "no fill"
# na de, bilkul Unity/StartApp wale test-mode pattern jaisa.
ADMOB_TEST_IDS = {
    "app_id":                "ca-app-pub-3940256099942544~3347511713",
    "banner":                "ca-app-pub-3940256099942544/6300978111",
    "interstitial":          "ca-app-pub-3940256099942544/1033173712",
    "rewarded":               "ca-app-pub-3940256099942544/5224354917",
    "rewarded_interstitial": "ca-app-pub-3940256099942544/5354046379",
    "app_open":              "ca-app-pub-3940256099942544/9257395921",
}

# AdMob ke supported ad formats — dashboard mein jitne bhi tick karo, sirf unhi
# ki Ad Unit ID field maangi jaati hai (banner alag se, baaki sab fullscreen).
ADMOB_AD_TYPES = ["banner", "interstitial", "rewarded", "rewarded_interstitial", "app_open"]


def make_main_activity_admob(pkg, app_id, banner_id, interstitial_id, rewarded_id,
                              content_type, content_value,
                              has_banner, has_interstitial, has_rewarded, auto_show,
                              test_mode=False, permissions=None,
                              rewarded_interstitial_id="", app_open_id="",
                              has_rewarded_interstitial=False, has_app_open=False,
                              host="", app_version=1):
    """AdMob (Google Mobile Ads SDK) integration — Unity/StartApp jaisa hi pattern:
    ad turant preload hoti hai (SDK init hote hi), auto-show ON hone par app open
    pe khud dikhti hai, aur JS bridge (window.NativeAds) + ads:// URL dono se
    manually bhi trigger ho sakti hai. Banner khud persistent rehta hai.

    AdMob ke 5 format support karte hain: Banner, Interstitial, Rewarded,
    Rewarded Interstitial, App Open — jo bhi tick karo sirf uski hi Ad Unit ID
    field maangi jaati hai aur wahi format app mein jud jaata hai. (Native
    Advanced isme nahi hai kyunki uske liye khud ka custom XML layout template
    chahiye hota hai — WebView-wrapper app mein natural jagah nahi hoti, isko
    alag se as an option add kar sakte hain agar chahiye.)

    NOTE (jaan-boojh kar NAHI kiya): koi bhi "har 0.1 second me naya ad request"
    wala auto-refresh loop nahi hai — AdMob policy expicitly isko "invalid
    traffic"/ad-fraud maanti hai aur account permanently ban kar deti hai. Ad
    load hote hi turant ready ho jaati hai (typically 1-3s network pe depend
    karta hai) — bas repeated spam-reload nahi karte.
    """
    dangerous_names = [p["name"] for p in (permissions or []) if p["dangerous"]]
    perm_imports = _perm_gate_imports()
    perm_fields  = _perm_gate_fields(dangerous_names)
    perm_gate    = _perm_gate_oncreate_block()
    perm_methods = _perm_gate_methods()
    origin_host  = _origin_host_java(content_type, content_value)
    ext_link_method = _external_link_method()
    update_check_call   = "        checkForUpdate();\n" if host else ""
    update_check_method = _update_check_method(pkg, host, app_version)

    if content_type == "url":
        load_line = f'webView.loadUrl("{content_value}");'
    else:
        # HTML content ab app ke assets/index.html ke roop mein rakha jaata hai
        # aur file:///android_asset/ se load hota hai — isse app PURI TARAH
        # OFFLINE chalta hai.
        load_line = 'webView.loadUrl("file:///android_asset/index.html");'

    b_id  = f'"{banner_id}"'               if has_banner                else 'null'
    i_id  = f'"{interstitial_id}"'         if has_interstitial          else 'null'
    r_id  = f'"{rewarded_id}"'             if has_rewarded              else 'null'
    ri_id = f'"{rewarded_interstitial_id}"' if has_rewarded_interstitial else 'null'
    ao_id = f'"{app_open_id}"'             if has_app_open              else 'null'

    r_vis = "View.VISIBLE" if (has_rewarded     and auto_show) else "View.GONE"
    i_vis = "View.VISIBLE" if (has_interstitial and auto_show) else "View.GONE"
    auto_j = "true" if auto_show else "false"

    banner_load_code = ""
    if has_banner:
        banner_load_code = """
        // AdMob Banner — ek baar load hota hai, refresh dashboard se (AdMob console
        // mein banner refresh rate configure hoti hai, minimum 30s — kabhi manually
        // fast-refresh mat karo, ye policy violation hai).
        bannerView = new AdView(this);
        bannerView.setAdUnitId(BANNER_ID);
        bannerView.setAdSize(AdSize.BANNER);
        bannerLayout.addView(bannerView);
        bannerView.loadAd(new AdRequest.Builder().build());"""

    return f"""package {pkg};

import android.app.Activity;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.util.Log;
import android.view.View;
import android.webkit.JavascriptInterface;
import android.webkit.WebChromeClient;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.Button;
import android.widget.FrameLayout;
import android.widget.Toast;
import com.google.android.gms.ads.AdError;
import com.google.android.gms.ads.AdRequest;
import com.google.android.gms.ads.AdSize;
import com.google.android.gms.ads.AdView;
import com.google.android.gms.ads.FullScreenContentCallback;
import com.google.android.gms.ads.LoadAdError;
import com.google.android.gms.ads.MobileAds;
import com.google.android.gms.ads.OnUserEarnedRewardListener;
import com.google.android.gms.ads.appopen.AppOpenAd;
import com.google.android.gms.ads.initialization.InitializationStatus;
import com.google.android.gms.ads.interstitial.InterstitialAd;
import com.google.android.gms.ads.interstitial.InterstitialAdLoadCallback;
import com.google.android.gms.ads.rewarded.RewardedAd;
import com.google.android.gms.ads.rewarded.RewardedAdLoadCallback;
import com.google.android.gms.ads.rewardedinterstitial.RewardedInterstitialAd;
import com.google.android.gms.ads.rewardedinterstitial.RewardedInterstitialAdLoadCallback;
import androidx.annotation.NonNull;
{perm_imports}
public class MainActivity extends Activity {{

    private static final String TAG = "AdMobApp";
    private static final String ORIGINAL_HOST = {origin_host};
    private static final String BANNER_ID               = {b_id};
    private static final String INTERSTITIAL_ID          = {i_id};
    private static final String REWARDED_ID              = {r_id};
    private static final String REWARDED_INTERSTITIAL_ID = {ri_id};
    private static final String APP_OPEN_ID               = {ao_id};
    private static final boolean AUTO_SHOW = {auto_j};
    private static final int RETRY_MS      = 2000;
    private static final int RETRY_MS_MAX  = 20000;
    private int interstitialRetryMs = RETRY_MS;
    private int rewardedRetryMs     = RETRY_MS;
    private int rewardedInterstitialRetryMs = RETRY_MS;
    private int appOpenRetryMs      = RETRY_MS;

    private WebView webView;
    private FrameLayout bannerLayout;
    private AdView bannerView;
    private Button btnRewarded, btnInterstitial;
    private View loadingOverlay, errorOverlay;
    private InterstitialAd interstitialAd;
    private RewardedAd rewardedAd;
    private RewardedInterstitialAd rewardedInterstitialAd;
    private AppOpenAd appOpenAd;
    private boolean loadingI = false, loadingR = false, pendingI = false, pendingR = false;
    private boolean loadingRI = false, loadingAO = false, pendingRI = false, showingAppOpen = false;
    private boolean sdkReady = false, autoFired = false;
    private int autoAttempts = 0;
    private final Handler handler = new Handler(Looper.getMainLooper());
{perm_fields}
    @Override
    protected void onCreate(Bundle savedInstanceState) {{
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main_admob);
{update_check_call}{perm_gate}
        webView         = findViewById(R.id.webView);
        bannerLayout    = findViewById(R.id.bannerLayout);
        btnRewarded     = findViewById(R.id.btnRewarded);
        btnInterstitial = findViewById(R.id.btnInterstitial);
        loadingOverlay  = findViewById(R.id.loadingOverlay);
        errorOverlay    = findViewById(R.id.errorOverlay);
        Button btnRetry = findViewById(R.id.btnRetry);
        btnRetry.setOnClickListener(v -> {{
            errorOverlay.setVisibility(View.GONE);
            loadingOverlay.setVisibility(View.VISIBLE);
            webView.reload();
        }});

        WebSettings ws = webView.getSettings();
        ws.setJavaScriptEnabled(true);
        ws.setDomStorageEnabled(true);
        ws.setLoadWithOverviewMode(true);
        ws.setUseWideViewPort(true);
        ws.setSupportMultipleWindows(true);
        ws.setJavaScriptCanOpenWindowsAutomatically(true);

        // JS Bridge: window.NativeAds.showRewarded() / showInterstitial()
        webView.addJavascriptInterface(new AdBridge(), "NativeAds");

        // URL Bridge: <a href="ads://show_rewarded"> or <a href="ads://show_interstitial">
        webView.setWebViewClient(new WebViewClient() {{
            @Override
            public boolean shouldOverrideUrlLoading(WebView v, String url) {{
                if (url.startsWith("ads://show_rewarded"))              {{ triggerRewarded();             return true; }}
                if (url.startsWith("ads://show_interstitial"))          {{ triggerInterstitial();          return true; }}
                if (url.startsWith("ads://show_rewarded_interstitial")) {{ triggerRewardedInterstitial();  return true; }}
                return openExternalIfNeeded(url);
            }}
            @Override
            public void onPageStarted(WebView v, String url, android.graphics.Bitmap favicon) {{
                errorOverlay.setVisibility(View.GONE);
                loadingOverlay.setVisibility(View.VISIBLE);
            }}
            @Override
            public void onPageFinished(WebView v, String url) {{
                loadingOverlay.setVisibility(View.GONE);
            }}
            @Override
            public void onReceivedError(WebView v, android.webkit.WebResourceRequest req,
                    android.webkit.WebResourceError err) {{
                if (req.isForMainFrame()) {{
                    loadingOverlay.setVisibility(View.GONE);
                    errorOverlay.setVisibility(View.VISIBLE);
                }}
            }}
        }});
        webView.setWebChromeClient(new WebChromeClient() {{
            @Override
            public boolean onCreateWindow(WebView view, boolean isDialog,
                    boolean isUserGesture, android.os.Message resultMsg) {{
                WebView.HitTestResult r = view.getHitTestResult();
                String u = r != null ? r.getExtra() : null;
                if (u != null) {{
                    if (!openExternalIfNeeded(u)) view.loadUrl(u);
                }}
                return false;
            }}
        }});
        {load_line}

        if (btnRewarded != null) {{
            btnRewarded.setVisibility({r_vis});
            btnRewarded.setOnClickListener(v -> triggerRewarded());
        }}
        if (btnInterstitial != null) {{
            btnInterstitial.setVisibility({i_vis});
            btnInterstitial.setOnClickListener(v -> triggerInterstitial());
        }}

        // Google Mobile Ads SDK init — hote hi sabhi selected formats turant load
        // hona shuru ho jaate hain (koi extra delay nahi).
        MobileAds.initialize(this, (InitializationStatus status) -> {{
            sdkReady = true;
{banner_load_code}
            if (INTERSTITIAL_ID != null)          loadInterstitial();
            if (REWARDED_ID != null)              loadRewarded();
            if (REWARDED_INTERSTITIAL_ID != null) loadRewardedInterstitial();
            if (APP_OPEN_ID != null)              loadAppOpen();
            if (AUTO_SHOW) maybeAutoShow();
        }});
    }}

    private void maybeAutoShow() {{
        if (autoFired || autoAttempts++ > 25) return;
        boolean rOk = REWARDED_ID == null     || rewardedAd != null;
        boolean iOk = INTERSTITIAL_ID == null || interstitialAd != null;
        if (!rOk || !iOk) {{ handler.postDelayed(this::maybeAutoShow, 600); return; }}
        autoFired = true;
        if (REWARDED_ID != null) {{
            showRewarded();
            if (INTERSTITIAL_ID != null) handler.postDelayed(this::showInterstitial, 4000);
        }} else if (INTERSTITIAL_ID != null) showInterstitial();
    }}

    private void triggerRewarded() {{
        runOnUiThread(() -> {{
            if (!sdkReady) {{ Toast.makeText(this,"SDK init ho raha...",Toast.LENGTH_SHORT).show(); return; }}
            if (rewardedAd != null) showRewarded();
            else {{ pendingR = true; Toast.makeText(this,"Loading, abhi aata hai...",Toast.LENGTH_SHORT).show(); loadRewarded(); }}
        }});
    }}

    private void triggerInterstitial() {{
        runOnUiThread(() -> {{
            if (!sdkReady) {{ Toast.makeText(this,"SDK init ho raha...",Toast.LENGTH_SHORT).show(); return; }}
            if (interstitialAd != null) showInterstitial();
            else {{ pendingI = true; Toast.makeText(this,"Loading, abhi aata hai...",Toast.LENGTH_SHORT).show(); loadInterstitial(); }}
        }});
    }}

    private void triggerRewardedInterstitial() {{
        runOnUiThread(() -> {{
            if (!sdkReady) {{ Toast.makeText(this,"SDK init ho raha...",Toast.LENGTH_SHORT).show(); return; }}
            if (rewardedInterstitialAd != null) showRewardedInterstitial();
            else {{ pendingRI = true; Toast.makeText(this,"Loading, abhi aata hai...",Toast.LENGTH_SHORT).show(); loadRewardedInterstitial(); }}
        }});
    }}

    private class AdBridge {{
        @JavascriptInterface public void showRewarded()             {{ triggerRewarded(); }}
        @JavascriptInterface public void showInterstitial()         {{ triggerInterstitial(); }}
        @JavascriptInterface public void showRewardedInterstitial() {{ triggerRewardedInterstitial(); }}
    }}

    // Native → WebView event bridge. Jis bhi website/app ke andar ye WebView chal
    // raha hai, wahan ka JS `window.onNativeAdEvent(event, adType)` define karke
    // ye events sun sakta hai: "loaded", "shown", "rewarded", "closed", "failed".
    // Security: "rewarded" SIRF AdMob ke apne OnUserEarnedRewardListener se hi
    // fire hota hai (Google apne server par ad completion verify karta hai) —
    // webpage ka JS ye event khud trigger nahi kar sakta, isliye reward
    // fake/scam nahi kiya ja sakta.
    private void fireWebEvent(String event, String adType) {{
        final String js = "javascript:(window.onNativeAdEvent&&window.onNativeAdEvent('" + event + "','" + adType + "'))";
        runOnUiThread(() -> {{ if (webView != null) webView.evaluateJavascript(js, null); }});
    }}

    private void loadInterstitial() {{
        if (INTERSTITIAL_ID == null || loadingI) return;
        loadingI = true;
        InterstitialAd.load(this, INTERSTITIAL_ID, new AdRequest.Builder().build(),
            new InterstitialAdLoadCallback() {{
                @Override public void onAdLoaded(@NonNull InterstitialAd ad) {{
                    loadingI = false; interstitialRetryMs = RETRY_MS;
                    interstitialAd = ad;
                    fireWebEvent("loaded", "interstitial");
                    if (pendingI) {{ pendingI = false; showInterstitial(); }}
                }}
                @Override public void onAdFailedToLoad(@NonNull LoadAdError err) {{
                    loadingI = false; interstitialAd = null;
                    Log.e(TAG, "Interstitial failed: " + err.getMessage());
                    fireWebEvent("failed", "interstitial");
                    handler.postDelayed(() -> loadInterstitial(), pendingI ? RETRY_MS : interstitialRetryMs);
                    interstitialRetryMs = Math.min(interstitialRetryMs * 2, RETRY_MS_MAX);
                }}
            }});
    }}

    private void loadRewarded() {{
        if (REWARDED_ID == null || loadingR) return;
        loadingR = true;
        RewardedAd.load(this, REWARDED_ID, new AdRequest.Builder().build(),
            new RewardedAdLoadCallback() {{
                @Override public void onAdLoaded(@NonNull RewardedAd ad) {{
                    loadingR = false; rewardedRetryMs = RETRY_MS;
                    rewardedAd = ad;
                    fireWebEvent("loaded", "rewarded");
                    if (pendingR) {{ pendingR = false; showRewarded(); }}
                }}
                @Override public void onAdFailedToLoad(@NonNull LoadAdError err) {{
                    loadingR = false; rewardedAd = null;
                    Log.e(TAG, "Rewarded failed: " + err.getMessage());
                    fireWebEvent("failed", "rewarded");
                    handler.postDelayed(() -> loadRewarded(), pendingR ? RETRY_MS : rewardedRetryMs);
                    rewardedRetryMs = Math.min(rewardedRetryMs * 2, RETRY_MS_MAX);
                }}
            }});
    }}

    private void loadRewardedInterstitial() {{
        if (REWARDED_INTERSTITIAL_ID == null || loadingRI) return;
        loadingRI = true;
        RewardedInterstitialAd.load(this, REWARDED_INTERSTITIAL_ID, new AdRequest.Builder().build(),
            new RewardedInterstitialAdLoadCallback() {{
                @Override public void onAdLoaded(@NonNull RewardedInterstitialAd ad) {{
                    loadingRI = false; rewardedInterstitialRetryMs = RETRY_MS;
                    rewardedInterstitialAd = ad;
                    fireWebEvent("loaded", "rewarded_interstitial");
                    if (pendingRI) {{ pendingRI = false; showRewardedInterstitial(); }}
                }}
                @Override public void onAdFailedToLoad(@NonNull LoadAdError err) {{
                    loadingRI = false; rewardedInterstitialAd = null;
                    Log.e(TAG, "Rewarded Interstitial failed: " + err.getMessage());
                    fireWebEvent("failed", "rewarded_interstitial");
                    handler.postDelayed(() -> loadRewardedInterstitial(), pendingRI ? RETRY_MS : rewardedInterstitialRetryMs);
                    rewardedInterstitialRetryMs = Math.min(rewardedInterstitialRetryMs * 2, RETRY_MS_MAX);
                }}
            }});
    }}

    private void loadAppOpen() {{
        if (APP_OPEN_ID == null || loadingAO) return;
        loadingAO = true;
        AppOpenAd.load(this, APP_OPEN_ID, new AdRequest.Builder().build(),
            new AppOpenAd.AppOpenAdLoadCallback() {{
                @Override public void onAdLoaded(@NonNull AppOpenAd ad) {{
                    loadingAO = false; appOpenRetryMs = RETRY_MS;
                    appOpenAd = ad;
                    fireWebEvent("loaded", "app_open");
                    // App Open ad standard practice ke mutabik app open/foreground
                    // hote hi ek baar dikhti hai — spam-reload/repeat show nahi karte.
                    if (AUTO_SHOW && !showingAppOpen) showAppOpen();
                }}
                @Override public void onAdFailedToLoad(@NonNull LoadAdError err) {{
                    loadingAO = false; appOpenAd = null;
                    Log.e(TAG, "App Open failed: " + err.getMessage());
                    fireWebEvent("failed", "app_open");
                    handler.postDelayed(() -> loadAppOpen(), appOpenRetryMs);
                    appOpenRetryMs = Math.min(appOpenRetryMs * 2, RETRY_MS_MAX);
                }}
            }});
    }}

    private void showInterstitial() {{
        if (interstitialAd == null) {{ loadInterstitial(); return; }}
        interstitialAd.setFullScreenContentCallback(new FullScreenContentCallback() {{
            @Override public void onAdShowedFullScreenContent() {{ fireWebEvent("shown", "interstitial"); }}
            @Override public void onAdDismissedFullScreenContent() {{ fireWebEvent("closed", "interstitial"); interstitialAd = null; loadInterstitial(); }}
            @Override public void onAdFailedToShowFullScreenContent(@NonNull AdError e) {{ fireWebEvent("failed", "interstitial"); interstitialAd = null; loadInterstitial(); }}
        }});
        interstitialAd.show(this);
    }}

    private void showRewarded() {{
        if (rewardedAd == null) {{ loadRewarded(); return; }}
        rewardedAd.setFullScreenContentCallback(new FullScreenContentCallback() {{
            @Override public void onAdShowedFullScreenContent() {{ fireWebEvent("shown", "rewarded"); }}
            @Override public void onAdDismissedFullScreenContent() {{ rewardedAd = null; loadRewarded(); }}
            @Override public void onAdFailedToShowFullScreenContent(@NonNull AdError e) {{ fireWebEvent("failed", "rewarded"); rewardedAd = null; loadRewarded(); }}
        }});
        rewardedAd.show(this, (OnUserEarnedRewardListener) rewardItem -> {{
            Toast.makeText(MainActivity.this, "🎁 Reward mila!", Toast.LENGTH_SHORT).show();
            fireWebEvent("rewarded", "rewarded"); // pura ad dekha — reward yahi se real hai
        }});
    }}

    private void showRewardedInterstitial() {{
        if (rewardedInterstitialAd == null) {{ loadRewardedInterstitial(); return; }}
        rewardedInterstitialAd.setFullScreenContentCallback(new FullScreenContentCallback() {{
            @Override public void onAdShowedFullScreenContent() {{ fireWebEvent("shown", "rewarded_interstitial"); }}
            @Override public void onAdDismissedFullScreenContent() {{ rewardedInterstitialAd = null; loadRewardedInterstitial(); }}
            @Override public void onAdFailedToShowFullScreenContent(@NonNull AdError e) {{ fireWebEvent("failed", "rewarded_interstitial"); rewardedInterstitialAd = null; loadRewardedInterstitial(); }}
        }});
        rewardedInterstitialAd.show(this, (OnUserEarnedRewardListener) rewardItem -> {{
            Toast.makeText(MainActivity.this, "🎁 Reward mila!", Toast.LENGTH_SHORT).show();
            fireWebEvent("rewarded", "rewarded_interstitial");
        }});
    }}

    private void showAppOpen() {{
        if (appOpenAd == null || showingAppOpen) return;
        showingAppOpen = true;
        appOpenAd.setFullScreenContentCallback(new FullScreenContentCallback() {{
            @Override public void onAdShowedFullScreenContent() {{ fireWebEvent("shown", "app_open"); }}
            @Override public void onAdDismissedFullScreenContent() {{ fireWebEvent("closed", "app_open"); showingAppOpen = false; appOpenAd = null; loadAppOpen(); }}
            @Override public void onAdFailedToShowFullScreenContent(@NonNull AdError e) {{ fireWebEvent("failed", "app_open"); showingAppOpen = false; appOpenAd = null; loadAppOpen(); }}
        }});
        appOpenAd.show(this);
    }}

    @Override protected void onResume() {{
        super.onResume();
        if (sdkReady) {{
            if (INTERSTITIAL_ID != null          && interstitialAd == null)          loadInterstitial();
            if (REWARDED_ID != null              && rewardedAd == null)              loadRewarded();
            if (REWARDED_INTERSTITIAL_ID != null && rewardedInterstitialAd == null)  loadRewardedInterstitial();
        }}
    }}
    @Override protected void onDestroy() {{
        if (bannerView != null) bannerView.destroy();
        handler.removeCallbacksAndMessages(null);
        super.onDestroy();
    }}
    @Override public void onBackPressed() {{ if (webView.canGoBack()) webView.goBack(); else super.onBackPressed(); }}
{ext_link_method}{perm_methods}{update_check_method}}}
"""


def make_main_activity_appodeal(pkg, app_key, content_type, content_value,
                                 has_banner, has_interstitial, has_rewarded, auto_show,
                                 test_mode=False, permissions=None):
    """Appodeal — mediation network (khud AdMob/Unity/Meta/etc. sab ko andar se
    mediate karta hai, isliye fill rate/eCPM sabse zyada milta hai — 'best' network
    isi wajah se kaha jaata hai). Ek hi App Key se Banner + Interstitial +
    Rewarded Video teeno chalte hain. Test Mode ON = Appodeal.setTesting(true),
    jisse dashboard pe koi real ad zone activate na ho tab bhi guaranteed test
    ad milta hai (StartApp/AdMob wale test-mode pattern jaisa hi)."""
    dangerous_names = [p["name"] for p in (permissions or []) if p["dangerous"]]
    perm_imports = _perm_gate_imports()
    perm_fields  = _perm_gate_fields(dangerous_names)
    perm_gate    = _perm_gate_oncreate_block()
    perm_methods = _perm_gate_methods()
    origin_host  = _origin_host_java(content_type, content_value)
    ext_link_method = _external_link_method()

    if content_type == "url":
        load_line = f'webView.loadUrl("{content_value}");'
    else:
        # HTML content ab app ke assets/index.html ke roop mein rakha jaata hai
        # aur file:///android_asset/ se load hota hai — isse app PURI TARAH
        # OFFLINE chalta hai.
        load_line = 'webView.loadUrl("file:///android_asset/index.html");'

    test_j = "true" if test_mode else "false"

    ad_type_flags = []
    if has_banner:       ad_type_flags.append("Appodeal.BANNER")
    if has_interstitial: ad_type_flags.append("Appodeal.INTERSTITIAL")
    if has_rewarded:      ad_type_flags.append("Appodeal.REWARDED_VIDEO")
    ad_types_java = " | ".join(ad_type_flags) if ad_type_flags else "0"

    banner_code = ""
    if has_banner:
        banner_code = """
        Appodeal.setBannerViewId(R.id.bannerLayout);"""

    r_vis = "View.VISIBLE" if (has_rewarded     and auto_show) else "View.GONE"
    i_vis = "View.VISIBLE" if (has_interstitial and auto_show) else "View.GONE"

    auto_code = ""
    if auto_show and has_interstitial:
        auto_code = """
                if (Appodeal.isLoaded(Appodeal.INTERSTITIAL)) Appodeal.show(MainActivity.this, Appodeal.INTERSTITIAL);"""

    return f"""package {pkg};

import android.app.Activity;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.util.Log;
import android.view.View;
import android.webkit.JavascriptInterface;
import android.webkit.WebChromeClient;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.Button;
import android.widget.FrameLayout;
import android.widget.Toast;
import com.appodeal.ads.Appodeal;
import com.appodeal.ads.InterstitialCallbacks;
import com.appodeal.ads.RewardedVideoCallbacks;
import com.appodeal.ads.BannerCallbacks;
import com.appodeal.ads.initializing.ApdInitializationCallback;
import com.appodeal.ads.initializing.ApdInitializationError;
{perm_imports}
public class MainActivity extends Activity {{

    private static final String TAG = "AppodealApp";
    private static final String APP_KEY = "{app_key}";
    private static final boolean TEST_MODE = {test_j};
    private static final int AD_TYPES = {ad_types_java};
    private static final String ORIGINAL_HOST = {origin_host};

    private WebView webView;
    private FrameLayout bannerLayout;
    private Button btnRewarded, btnInterstitial;
    private View loadingOverlay, errorOverlay;
    private final Handler handler = new Handler(Looper.getMainLooper());
{perm_fields}
    @Override
    protected void onCreate(Bundle savedInstanceState) {{
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main_appodeal);
{perm_gate}
        webView         = findViewById(R.id.webView);
        bannerLayout    = findViewById(R.id.bannerLayout);
        btnRewarded     = findViewById(R.id.btnRewarded);
        btnInterstitial = findViewById(R.id.btnInterstitial);
        loadingOverlay  = findViewById(R.id.loadingOverlay);
        errorOverlay    = findViewById(R.id.errorOverlay);
        Button btnRetry = findViewById(R.id.btnRetry);
        btnRetry.setOnClickListener(v -> {{
            errorOverlay.setVisibility(View.GONE);
            loadingOverlay.setVisibility(View.VISIBLE);
            webView.reload();
        }});

        WebSettings ws = webView.getSettings();
        ws.setJavaScriptEnabled(true);
        ws.setDomStorageEnabled(true);
        ws.setLoadWithOverviewMode(true);
        ws.setUseWideViewPort(true);
        ws.setSupportMultipleWindows(true);
        ws.setJavaScriptCanOpenWindowsAutomatically(true);

        // JS Bridge: window.NativeAds.showRewarded() / showInterstitial()
        webView.addJavascriptInterface(new AdBridge(), "NativeAds");

        // URL Bridge: <a href="ads://show_rewarded"> or <a href="ads://show_interstitial">
        webView.setWebViewClient(new WebViewClient() {{
            @Override
            public boolean shouldOverrideUrlLoading(WebView v, String url) {{
                if (url.startsWith("ads://show_rewarded"))     {{ showRewarded();     return true; }}
                if (url.startsWith("ads://show_interstitial")) {{ showInterstitial(); return true; }}
                return openExternalIfNeeded(url);
            }}
            @Override
            public void onPageStarted(WebView v, String url, android.graphics.Bitmap favicon) {{
                errorOverlay.setVisibility(View.GONE);
                loadingOverlay.setVisibility(View.VISIBLE);
            }}
            @Override
            public void onPageFinished(WebView v, String url) {{
                loadingOverlay.setVisibility(View.GONE);
            }}
            @Override
            public void onReceivedError(WebView v, android.webkit.WebResourceRequest req,
                    android.webkit.WebResourceError err) {{
                if (req.isForMainFrame()) {{
                    loadingOverlay.setVisibility(View.GONE);
                    errorOverlay.setVisibility(View.VISIBLE);
                }}
            }}
        }});
        webView.setWebChromeClient(new WebChromeClient() {{
            @Override
            public boolean onCreateWindow(WebView view, boolean isDialog,
                    boolean isUserGesture, android.os.Message resultMsg) {{
                WebView.HitTestResult r = view.getHitTestResult();
                String u = r != null ? r.getExtra() : null;
                if (u != null) {{
                    if (!openExternalIfNeeded(u)) view.loadUrl(u);
                }}
                return false;
            }}
        }});
        {load_line}

        // Test Mode ON = dashboard pe zone activate na ho tab bhi guaranteed test ad.
        Appodeal.setTesting(TEST_MODE);
        Appodeal.setAutoCache(Appodeal.INTERSTITIAL | Appodeal.REWARDED_VIDEO, true);
        {banner_code}

        Appodeal.setInterstitialCallbacks(new InterstitialCallbacks() {{
            @Override public void onInterstitialLoaded(boolean isPrecache) {{ fireWebEvent("loaded", "interstitial"); }}
            @Override public void onInterstitialFailedToLoad() {{ Log.e(TAG, "Interstitial no fill"); fireWebEvent("failed", "interstitial"); }}
            @Override public void onInterstitialShown() {{ fireWebEvent("shown", "interstitial"); }}
            @Override public void onInterstitialShowFailed() {{ fireWebEvent("failed", "interstitial"); }}
            @Override public void onInterstitialClicked() {{}}
            @Override public void onInterstitialClosed() {{ fireWebEvent("closed", "interstitial"); }}
            @Override public void onInterstitialExpired() {{}}
        }});
        Appodeal.setRewardedVideoCallbacks(new RewardedVideoCallbacks() {{
            @Override public void onRewardedVideoLoaded(boolean isPrecache) {{ fireWebEvent("loaded", "rewarded"); }}
            @Override public void onRewardedVideoFailedToLoad() {{ Log.e(TAG, "Rewarded no fill"); fireWebEvent("failed", "rewarded"); }}
            @Override public void onRewardedVideoShown() {{ fireWebEvent("shown", "rewarded"); }}
            @Override public void onRewardedVideoShowFailed() {{ fireWebEvent("failed", "rewarded"); }}
            @Override public void onRewardedVideoClicked() {{}}
            @Override public void onRewardedVideoFinished(double amount, String currency) {{
                runOnUiThread(() -> Toast.makeText(MainActivity.this, "🎁 Reward mila!", Toast.LENGTH_SHORT).show());
                fireWebEvent("rewarded", "rewarded"); // pura video dekha — reward yahi se real hai
            }}
            @Override public void onRewardedVideoClosed(boolean finished) {{ if (!finished) fireWebEvent("closed", "rewarded"); }}
            @Override public void onRewardedVideoExpired() {{}}
        }});

        Appodeal.initialize(this, APP_KEY, AD_TYPES, new ApdInitializationCallback() {{
            @Override public void onInitializationFinished(java.util.List<ApdInitializationError> errors) {{{auto_code}
            }}
        }});

        if (btnRewarded != null) {{
            btnRewarded.setVisibility({r_vis});
            btnRewarded.setOnClickListener(v -> showRewarded());
        }}
        if (btnInterstitial != null) {{
            btnInterstitial.setVisibility({i_vis});
            btnInterstitial.setOnClickListener(v -> showInterstitial());
        }}
    }}

    private void showInterstitial() {{
        if (Appodeal.isLoaded(Appodeal.INTERSTITIAL)) {{
            Appodeal.show(this, Appodeal.INTERSTITIAL);
        }} else {{
            Toast.makeText(this, "Ad load ho raha hai, ek pal ruko...", Toast.LENGTH_SHORT).show();
        }}
    }}

    private void showRewarded() {{
        if (Appodeal.isLoaded(Appodeal.REWARDED_VIDEO)) {{
            Appodeal.show(this, Appodeal.REWARDED_VIDEO);
        }} else {{
            Toast.makeText(this, "Ad load ho raha hai, ek pal ruko...", Toast.LENGTH_SHORT).show();
        }}
    }}

    private class AdBridge {{
        @JavascriptInterface public void showRewarded()     {{ runOnUiThread(MainActivity.this::showRewarded); }}
        @JavascriptInterface public void showInterstitial() {{ runOnUiThread(MainActivity.this::showInterstitial); }}
    }}

    // Native → WebView event bridge. Jis bhi website/app ke andar ye WebView chal
    // raha hai, wahan ka JS `window.onNativeAdEvent(event, adType)` define karke
    // ye events sun sakta hai: "loaded", "shown", "rewarded", "closed", "failed".
    // Security: "rewarded" SIRF Appodeal ke apne onRewardedVideoFinished()
    // callback se hi fire hota hai (matlab video pura dekha gaya, mediated
    // network ne khud confirm kiya) — webpage ka JS ye event khud trigger
    // nahi kar sakta, isliye reward fake/scam nahi kiya ja sakta.
    private void fireWebEvent(String event, String adType) {{
        final String js = "javascript:(window.onNativeAdEvent&&window.onNativeAdEvent('" + event + "','" + adType + "'))";
        runOnUiThread(() -> {{ if (webView != null) webView.evaluateJavascript(js, null); }});
    }}

    @Override protected void onDestroy() {{
        handler.removeCallbacksAndMessages(null);
        super.onDestroy();
    }}
    @Override public void onBackPressed() {{
        if (webView.canGoBack()) webView.goBack(); else super.onBackPressed();
    }}
{ext_link_method}{perm_methods}}}
"""


def make_main_activity_yandex(pkg, banner_id, interstitial_id, rewarded_id,
                               content_type, content_value,
                               has_banner, has_interstitial, has_rewarded, auto_show,
                               test_mode=False, permissions=None):
    """Yandex Mobile Ads SDK (Yandex Advertising Network / Yandex Ads Boost) —
    AdMob wale pattern jaisa hi: Banner/Interstitial/Rewarded, alag-alag Ad Unit
    ID per format (R-M-XXXXXX-Y jaisi id Yandex Ads console se milti hai), JS
    bridge + ads:// URL dono se trigger hota hai.

    NOTE: class/method names Yandex Mobile Ads SDK 8.x (Java) ke docs ke
    mutabik hain — SDK har kuch mahine major version bump karta hai aur kabhi
    kabhi method rename bhi ho jaate hain, isliye pehli baar build karne ke
    baad CI log zaroor check karna, exact SDK version ke against verify karke.
    """
    dangerous_names = [p["name"] for p in (permissions or []) if p["dangerous"]]
    perm_imports = _perm_gate_imports()
    perm_fields  = _perm_gate_fields(dangerous_names)
    perm_gate    = _perm_gate_oncreate_block()
    perm_methods = _perm_gate_methods()
    origin_host  = _origin_host_java(content_type, content_value)
    ext_link_method = _external_link_method()

    if content_type == "url":
        load_line = f'webView.loadUrl("{content_value}");'
    else:
        # HTML content ab app ke assets/index.html ke roop mein rakha jaata hai
        # aur file:///android_asset/ se load hota hai — isse app PURI TARAH
        # OFFLINE chalta hai.
        load_line = 'webView.loadUrl("file:///android_asset/index.html");'

    # Test mode ON hone par Yandex ka official demo ad unit ID use karte hain
    # (dashboard pe zone activate na ho tab bhi hamesha fill milta hai) — real
    # ID pe bhi 'no fill' aata rehta hai jab tak zone properly set na ho.
    b_id = f'"{banner_id}"'       if has_banner       else 'null'
    i_id = f'"{interstitial_id}"' if has_interstitial else 'null'
    r_id = f'"{rewarded_id}"'     if has_rewarded     else 'null'
    if test_mode:
        b_id = '"demo-banner-yandex"'       if has_banner       else 'null'
        i_id = '"demo-interstitial-yandex"' if has_interstitial else 'null'
        r_id = '"demo-rewarded-yandex"'     if has_rewarded     else 'null'

    r_vis = "View.VISIBLE" if (has_rewarded     and auto_show) else "View.GONE"
    i_vis = "View.VISIBLE" if (has_interstitial and auto_show) else "View.GONE"
    auto_j = "true" if auto_show else "false"

    banner_load_code = ""
    if has_banner:
        banner_load_code = """
        // Yandex adaptive sticky banner — screen ki poori width use karta hai
        // (DisplayMetrics.widthPixels/density ek float deta hai, lekin stickySize()
        // ko int adWidth chahiye — Math.round() se int banate hain, jaisa Yandex ke
        // apne docs bhi karte hain)
        bannerAdView = new BannerAdView(this);
        android.util.DisplayMetrics dm = getResources().getDisplayMetrics();
        int adWidthDp = Math.round(dm.widthPixels / dm.density);
        bannerAdView.setAdSize(BannerAdSize.stickySize(this, adWidthDp));
        bannerAdView.setAdUnitId(BANNER_ID);
        bannerLayout.addView(bannerAdView);
        bannerAdView.setBannerAdEventListener(new BannerAdEventListener() {
            @Override public void onAdLoaded() {}
            @Override public void onAdFailedToLoad(@NonNull AdRequestError error) {
                Log.e(TAG, "Banner failed: " + error.getDescription());
            }
            @Override public void onAdClicked() {}
            @Override public void onLeftApplication() {}
            @Override public void onReturnedToApplication() {}
            @Override public void onImpression(@Nullable ImpressionData data) {}
        });
        bannerAdView.loadAd(new AdRequest.Builder().build());"""

    return f"""package {pkg};

import android.app.Activity;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.util.Log;
import android.view.View;
import android.webkit.JavascriptInterface;
import android.webkit.WebChromeClient;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.Button;
import android.widget.FrameLayout;
import android.widget.Toast;
import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import com.yandex.mobile.ads.banner.BannerAdEventListener;
import com.yandex.mobile.ads.banner.BannerAdSize;
import com.yandex.mobile.ads.banner.BannerAdView;
import com.yandex.mobile.ads.common.AdRequest;
import com.yandex.mobile.ads.common.AdRequestError;
import com.yandex.mobile.ads.common.ImpressionData;
import com.yandex.mobile.ads.common.InitializationListener;
import com.yandex.mobile.ads.common.YandexAds;
import com.yandex.mobile.ads.interstitial.InterstitialAd;
import com.yandex.mobile.ads.interstitial.InterstitialAdEventListener;
import com.yandex.mobile.ads.interstitial.InterstitialAdLoadListener;
import com.yandex.mobile.ads.interstitial.InterstitialAdLoader;
import com.yandex.mobile.ads.rewarded.Reward;
import com.yandex.mobile.ads.rewarded.RewardedAd;
import com.yandex.mobile.ads.rewarded.RewardedAdEventListener;
import com.yandex.mobile.ads.rewarded.RewardedAdLoadListener;
import com.yandex.mobile.ads.rewarded.RewardedAdLoader;
{perm_imports}
public class MainActivity extends Activity {{

    private static final String TAG = "YandexAdsApp";
    private static final String ORIGINAL_HOST = {origin_host};
    private static final String BANNER_ID       = {b_id};
    private static final String INTERSTITIAL_ID = {i_id};
    private static final String REWARDED_ID     = {r_id};
    private static final boolean AUTO_SHOW = {auto_j};
    private static final int RETRY_MS      = 2000;
    private static final int RETRY_MS_MAX  = 20000;
    private int interstitialRetryMs = RETRY_MS;
    private int rewardedRetryMs     = RETRY_MS;

    private WebView webView;
    private FrameLayout bannerLayout;
    private BannerAdView bannerAdView;
    private Button btnRewarded, btnInterstitial;
    private View loadingOverlay, errorOverlay;
    private InterstitialAdLoader interstitialAdLoader;
    private RewardedAdLoader rewardedAdLoader;
    private InterstitialAd interstitialAd;
    private RewardedAd rewardedAd;
    private boolean loadingI = false, loadingR = false, pendingI = false, pendingR = false;
    private boolean sdkReady = false, autoFired = false;
    private int autoAttempts = 0;
    private final Handler handler = new Handler(Looper.getMainLooper());
{perm_fields}
    @Override
    protected void onCreate(Bundle savedInstanceState) {{
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main_yandex);
{perm_gate}
        webView         = findViewById(R.id.webView);
        bannerLayout    = findViewById(R.id.bannerLayout);
        btnRewarded     = findViewById(R.id.btnRewarded);
        btnInterstitial = findViewById(R.id.btnInterstitial);
        loadingOverlay  = findViewById(R.id.loadingOverlay);
        errorOverlay    = findViewById(R.id.errorOverlay);
        Button btnRetry = findViewById(R.id.btnRetry);
        btnRetry.setOnClickListener(v -> {{
            errorOverlay.setVisibility(View.GONE);
            loadingOverlay.setVisibility(View.VISIBLE);
            webView.reload();
        }});

        WebSettings ws = webView.getSettings();
        ws.setJavaScriptEnabled(true);
        ws.setDomStorageEnabled(true);
        ws.setLoadWithOverviewMode(true);
        ws.setUseWideViewPort(true);
        ws.setSupportMultipleWindows(true);
        ws.setJavaScriptCanOpenWindowsAutomatically(true);

        // JS Bridge: window.NativeAds.showRewarded() / showInterstitial()
        webView.addJavascriptInterface(new AdBridge(), "NativeAds");

        // URL Bridge: <a href="ads://show_rewarded"> or <a href="ads://show_interstitial">
        webView.setWebViewClient(new WebViewClient() {{
            @Override
            public boolean shouldOverrideUrlLoading(WebView v, String url) {{
                if (url.startsWith("ads://show_rewarded"))     {{ triggerRewarded();     return true; }}
                if (url.startsWith("ads://show_interstitial")) {{ triggerInterstitial(); return true; }}
                return openExternalIfNeeded(url);
            }}
            @Override
            public void onPageStarted(WebView v, String url, android.graphics.Bitmap favicon) {{
                errorOverlay.setVisibility(View.GONE);
                loadingOverlay.setVisibility(View.VISIBLE);
            }}
            @Override
            public void onPageFinished(WebView v, String url) {{
                loadingOverlay.setVisibility(View.GONE);
            }}
            @Override
            public void onReceivedError(WebView v, android.webkit.WebResourceRequest req,
                    android.webkit.WebResourceError err) {{
                if (req.isForMainFrame()) {{
                    loadingOverlay.setVisibility(View.GONE);
                    errorOverlay.setVisibility(View.VISIBLE);
                }}
            }}
        }});
        webView.setWebChromeClient(new WebChromeClient() {{
            @Override
            public boolean onCreateWindow(WebView view, boolean isDialog,
                    boolean isUserGesture, android.os.Message resultMsg) {{
                WebView.HitTestResult r = view.getHitTestResult();
                String u = r != null ? r.getExtra() : null;
                if (u != null) {{
                    if (!openExternalIfNeeded(u)) view.loadUrl(u);
                }}
                return false;
            }}
        }});
        {load_line}

        if (btnRewarded != null) {{
            btnRewarded.setVisibility({r_vis});
            btnRewarded.setOnClickListener(v -> triggerRewarded());
        }}
        if (btnInterstitial != null) {{
            btnInterstitial.setVisibility({i_vis});
            btnInterstitial.setOnClickListener(v -> triggerInterstitial());
        }}

        // Yandex Mobile Ads SDK init — hote hi selected formats turant load
        // hona shuru ho jaate hain.
        YandexAds.initialize(this, (InitializationListener) () -> {{
            sdkReady = true;
{banner_load_code}
            if (INTERSTITIAL_ID != null) loadInterstitial();
            if (REWARDED_ID != null)     loadRewarded();
            if (AUTO_SHOW) maybeAutoShow();
        }});
    }}

    private void maybeAutoShow() {{
        if (autoFired || autoAttempts++ > 25) return;
        boolean rOk = REWARDED_ID == null     || rewardedAd != null;
        boolean iOk = INTERSTITIAL_ID == null || interstitialAd != null;
        if (!rOk || !iOk) {{ handler.postDelayed(this::maybeAutoShow, 600); return; }}
        autoFired = true;
        if (REWARDED_ID != null) {{
            showRewarded();
            if (INTERSTITIAL_ID != null) handler.postDelayed(this::showInterstitial, 4000);
        }} else if (INTERSTITIAL_ID != null) showInterstitial();
    }}

    private void triggerRewarded() {{
        runOnUiThread(() -> {{
            if (!sdkReady) {{ Toast.makeText(this,"SDK init ho raha...",Toast.LENGTH_SHORT).show(); return; }}
            if (rewardedAd != null) showRewarded();
            else {{ pendingR = true; Toast.makeText(this,"Loading, abhi aata hai...",Toast.LENGTH_SHORT).show(); loadRewarded(); }}
        }});
    }}

    private void triggerInterstitial() {{
        runOnUiThread(() -> {{
            if (!sdkReady) {{ Toast.makeText(this,"SDK init ho raha...",Toast.LENGTH_SHORT).show(); return; }}
            if (interstitialAd != null) showInterstitial();
            else {{ pendingI = true; Toast.makeText(this,"Loading, abhi aata hai...",Toast.LENGTH_SHORT).show(); loadInterstitial(); }}
        }});
    }}

    private class AdBridge {{
        @JavascriptInterface public void showRewarded()     {{ triggerRewarded(); }}
        @JavascriptInterface public void showInterstitial() {{ triggerInterstitial(); }}
    }}

    // Native → WebView event bridge. Jis bhi website/app ke andar ye WebView chal
    // raha hai, wahan ka JS `window.onNativeAdEvent(event, adType)` define karke
    // ye events sun sakta hai: "loaded", "shown", "rewarded", "closed", "failed".
    // Security: "rewarded" SIRF Yandex ke apne RewardedAdEventListener.onRewarded()
    // se hi fire hota hai — webpage ka JS ye event khud trigger nahi kar sakta,
    // isliye reward fake/scam nahi kiya ja sakta.
    private void fireWebEvent(String event, String adType) {{
        final String js = "javascript:(window.onNativeAdEvent&&window.onNativeAdEvent('" + event + "','" + adType + "'))";
        runOnUiThread(() -> {{ if (webView != null) webView.evaluateJavascript(js, null); }});
    }}

    private void loadInterstitial() {{
        if (INTERSTITIAL_ID == null || loadingI) return;
        loadingI = true;
        interstitialAdLoader = new InterstitialAdLoader(this);
        interstitialAdLoader.setAdLoadListener(new InterstitialAdLoadListener() {{
            @Override public void onAdLoaded(@NonNull InterstitialAd ad) {{
                loadingI = false; interstitialRetryMs = RETRY_MS;
                interstitialAd = ad;
                fireWebEvent("loaded", "interstitial");
                ad.setAdEventListener(new InterstitialAdEventListener() {{
                    @Override public void onAdShown() {{ fireWebEvent("shown", "interstitial"); }}
                    @Override public void onAdFailedToShow(@NonNull com.yandex.mobile.ads.common.AdError error) {{
                        fireWebEvent("failed", "interstitial");
                        interstitialAd = null; loadInterstitial();
                    }}
                    @Override public void onAdDismissed() {{ fireWebEvent("closed", "interstitial"); interstitialAd = null; loadInterstitial(); }}
                    @Override public void onAdClicked() {{}}
                    @Override public void onAdImpression(@Nullable ImpressionData data) {{}}
                }});
                if (pendingI) {{ pendingI = false; showInterstitial(); }}
            }}
            @Override public void onAdFailedToLoad(@NonNull AdRequestError error) {{
                loadingI = false; interstitialAd = null;
                Log.e(TAG, "Interstitial failed: " + error.getDescription());
                fireWebEvent("failed", "interstitial");
                handler.postDelayed(() -> loadInterstitial(), pendingI ? RETRY_MS : interstitialRetryMs);
                interstitialRetryMs = Math.min(interstitialRetryMs * 2, RETRY_MS_MAX);
            }}
        }});
        interstitialAdLoader.loadAd(new AdRequest.Builder(INTERSTITIAL_ID).build());
    }}

    private void loadRewarded() {{
        if (REWARDED_ID == null || loadingR) return;
        loadingR = true;
        rewardedAdLoader = new RewardedAdLoader(this);
        rewardedAdLoader.setAdLoadListener(new RewardedAdLoadListener() {{
            @Override public void onAdLoaded(@NonNull RewardedAd ad) {{
                loadingR = false; rewardedRetryMs = RETRY_MS;
                rewardedAd = ad;
                fireWebEvent("loaded", "rewarded");
                ad.setAdEventListener(new RewardedAdEventListener() {{
                    @Override public void onAdShown() {{ fireWebEvent("shown", "rewarded"); }}
                    @Override public void onAdFailedToShow(@NonNull com.yandex.mobile.ads.common.AdError error) {{
                        fireWebEvent("failed", "rewarded");
                        rewardedAd = null; loadRewarded();
                    }}
                    @Override public void onAdDismissed() {{ rewardedAd = null; loadRewarded(); }}
                    @Override public void onAdClicked() {{}}
                    @Override public void onAdImpression(@Nullable ImpressionData data) {{}}
                    @Override public void onRewarded(@NonNull Reward reward) {{
                        Toast.makeText(MainActivity.this, "🎁 Reward mila!", Toast.LENGTH_SHORT).show();
                        fireWebEvent("rewarded", "rewarded"); // pura ad dekha — reward yahi se real hai
                    }}
                }});
                if (pendingR) {{ pendingR = false; showRewarded(); }}
            }}
            @Override public void onAdFailedToLoad(@NonNull AdRequestError error) {{
                loadingR = false; rewardedAd = null;
                Log.e(TAG, "Rewarded failed: " + error.getDescription());
                fireWebEvent("failed", "rewarded");
                handler.postDelayed(() -> loadRewarded(), pendingR ? RETRY_MS : rewardedRetryMs);
                rewardedRetryMs = Math.min(rewardedRetryMs * 2, RETRY_MS_MAX);
            }}
        }});
        rewardedAdLoader.loadAd(new AdRequest.Builder(REWARDED_ID).build());
    }}

    private void showInterstitial() {{
        if (interstitialAd == null) {{ loadInterstitial(); return; }}
        interstitialAd.show(this);
    }}

    private void showRewarded() {{
        if (rewardedAd == null) {{ loadRewarded(); return; }}
        rewardedAd.show(this);
    }}

    @Override protected void onResume() {{
        super.onResume();
        if (sdkReady) {{
            if (INTERSTITIAL_ID != null && interstitialAd == null) loadInterstitial();
            if (REWARDED_ID != null     && rewardedAd == null)     loadRewarded();
        }}
    }}
    @Override protected void onDestroy() {{
        if (bannerAdView != null) bannerAdView.destroy();
        handler.removeCallbacksAndMessages(null);
        super.onDestroy();
    }}
    @Override public void onBackPressed() {{ if (webView.canGoBack()) webView.goBack(); else super.onBackPressed(); }}
{ext_link_method}{perm_methods}}}
"""


def make_manifest(pkg, app_name, network="unity", has_icon=False, extra_permissions=None,
                  admob_app_id=None, enable_push=False):
    icon_attrs = ' android:icon="@mipmap/ic_launcher" android:roundIcon="@mipmap/ic_launcher_round"' if has_icon else ""
    # User ne jitni bhi extra permissions select ki hain (koi limit nahi) — un sab ki
    # <uses-permission> line yahan add hoti hai. INTERNET / ACCESS_NETWORK_STATE
    # already hardcoded hain niche isliye unko dobara add nahi karte (duplicate se bachne ke liye).
    extra_perm_lines = ""
    already = {"android.permission.INTERNET", "android.permission.ACCESS_NETWORK_STATE"}
    perm_lines = []
    # Push ke liye: POST_NOTIFICATIONS (Android 13+) + RECEIVE_BOOT_COMPLETED —
    # ye manifest mein zaroori hain lekin runtime-blocking-gate mein NAHI jaate.
    if enable_push:
        push_manifest_perms = [
            "android.permission.POST_NOTIFICATIONS",
            "android.permission.RECEIVE_BOOT_COMPLETED",
        ]
        for n in push_manifest_perms:
            if n not in already:
                already.add(n)
                perm_lines.append(f'    <uses-permission android:name="{n}"/>')
    if extra_permissions:
        for p in extra_permissions:
            if p["name"] not in already:
                already.add(p["name"])
                perm_lines.append(f'    <uses-permission android:name="{p["name"]}"/>')
    if perm_lines:
        extra_perm_lines = "\n" + "\n".join(perm_lines)
    unity_activities = ""
    if network == "unity":
        unity_activities = """
        <activity android:name="com.unity3d.ads.adunit.AdUnitActivity"
            android:configChanges="fontScale|keyboard|keyboardHidden|locale|mnc|mcc|navigation|orientation|screenLayout|screenSize|smallestScreenSize|uiMode|touchscreen"
            android:hardwareAccelerated="true"
            android:theme="@android:style/Theme.NoTitleBar.Fullscreen"/>
        <activity android:name="com.unity3d.ads.adunit.AdUnitTransparentActivity"
            android:configChanges="fontScale|keyboard|keyboardHidden|locale|mnc|mcc|navigation|orientation|screenLayout|screenSize|smallestScreenSize|uiMode|touchscreen"
            android:hardwareAccelerated="true"
            android:theme="@android:style/Theme.Translucent.NoTitleBar.Fullscreen"/>"""

    # AdMob ko manifest mein apna App ID (ca-app-pub-...~....) bataana zaroori hai —
    # warna app crash hoga "missing application ID" error ke saath. Ye Unity Game ID
    # / StartApp App ID se bilkul alag cheez hai (wo sirf code mein use hoti hain).
    admob_meta = ""
    if network == "admob" and admob_app_id:
        admob_meta = f"""
        <meta-data android:name="com.google.android.gms.ads.APPLICATION_ID"
            android:value="{admob_app_id}"/>"""

    push_receiver_xml = ""
    if enable_push:
        push_action = f"{pkg}.PUSH_CHECK"
        push_receiver_xml = f"""
        <receiver android:name=".PushCheckReceiver" android:exported="false">
            <intent-filter>
                <action android:name="{push_action}"/>
                <action android:name="android.intent.action.BOOT_COMPLETED"/>
            </intent-filter>
        </receiver>"""

    return f"""<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android">
    <uses-permission android:name="android.permission.INTERNET"/>
    <uses-permission android:name="android.permission.ACCESS_NETWORK_STATE"/>{extra_perm_lines}
    <application android:label="{app_name}" android:allowBackup="true"
        android:usesCleartextTraffic="true"{icon_attrs}
        android:theme="@style/Theme.AppCompat.NoActionBar">
        <activity android:name=".MainActivity" android:exported="true"
            android:configChanges="keyboard|keyboardHidden|orientation|screenSize">
            <intent-filter>
                <action android:name="android.intent.action.MAIN"/>
                <category android:name="android.intent.category.LAUNCHER"/>
            </intent-filter>
        </activity>{unity_activities}{admob_meta}{push_receiver_xml}
    </application>
</manifest>
"""


LOADING_OVERLAY_XML = """
    <FrameLayout android:id="@+id/loadingOverlay"
        android:layout_width="match_parent" android:layout_height="match_parent"
        android:background="#121212" android:clickable="true" android:focusable="true">
        <LinearLayout android:layout_width="wrap_content" android:layout_height="wrap_content"
            android:layout_gravity="center" android:orientation="vertical" android:gravity="center">
            <TextView android:text="@string/app_name" android:textColor="#FFFFFF"
                android:textSize="18sp" android:textStyle="bold" android:layout_marginBottom="20dp"
                android:layout_width="wrap_content" android:layout_height="wrap_content"/>
            <ProgressBar android:layout_width="wrap_content" android:layout_height="wrap_content"/>
        </LinearLayout>
    </FrameLayout>
    <FrameLayout android:id="@+id/errorOverlay" android:visibility="gone"
        android:layout_width="match_parent" android:layout_height="match_parent"
        android:background="#121212" android:clickable="true" android:focusable="true">
        <LinearLayout android:layout_width="wrap_content" android:layout_height="wrap_content"
            android:layout_gravity="center" android:orientation="vertical" android:gravity="center"
            android:padding="24dp">
            <TextView android:text="⚠️ Load nahi ho paya" android:textColor="#FFFFFF"
                android:textSize="18sp" android:textStyle="bold" android:layout_marginBottom="8dp"
                android:layout_width="wrap_content" android:layout_height="wrap_content"/>
            <TextView android:text="Internet check karo aur dobara try karo"
                android:textColor="#AAAAAA" android:textSize="14sp" android:layout_marginBottom="20dp"
                android:gravity="center"
                android:layout_width="wrap_content" android:layout_height="wrap_content"/>
            <Button android:id="@+id/btnRetry" android:text="Try Again"
                android:textColor="#FFFFFF" android:backgroundTint="#4CAF50"
                android:layout_width="wrap_content" android:layout_height="wrap_content"/>
        </LinearLayout>
    </FrameLayout>"""


# Permissions gate overlay (auto-added) — app open hote hi sabse upar dikhta hai
# jab tak zaroori permissions allow nahi ho jaatin. Default GONE rehta hai;
# MainActivity isse VISIBLE karta hai sirf tab jab koi runtime permission pending ho.
PERMISSION_OVERLAY_XML = """
    <FrameLayout android:id="@+id/permOverlay" android:visibility="gone"
        android:layout_width="match_parent" android:layout_height="match_parent"
        android:background="#121212" android:clickable="true" android:focusable="true">
        <LinearLayout android:layout_width="wrap_content" android:layout_height="wrap_content"
            android:layout_gravity="center" android:orientation="vertical" android:gravity="center"
            android:padding="28dp">
            <TextView android:text="🔐 Permissions Required" android:textColor="#FFFFFF"
                android:textSize="19sp" android:textStyle="bold" android:layout_marginBottom="10dp"
                android:layout_width="wrap_content" android:layout_height="wrap_content"/>
            <TextView android:id="@+id/permMessage"
                android:text="Is app ko chalane ke liye kuch permissions allow karni hongi."
                android:textColor="#AAAAAA" android:textSize="14sp" android:layout_marginBottom="22dp"
                android:gravity="center" android:layout_width="260dp" android:layout_height="wrap_content"/>
            <Button android:id="@+id/btnGrantPermissions" android:text="Allow Permissions"
                android:textColor="#FFFFFF" android:backgroundTint="#4CAF50"
                android:layout_marginBottom="10dp"
                android:layout_width="wrap_content" android:layout_height="wrap_content"/>
            <Button android:id="@+id/btnOpenSettings" android:text="Open App Settings"
                android:textColor="#FFFFFF" android:backgroundTint="#555555"
                android:layout_width="wrap_content" android:layout_height="wrap_content"/>
        </LinearLayout>
    </FrameLayout>"""


def make_layout_unity():
    return f"""<?xml version="1.0" encoding="utf-8"?>
<FrameLayout xmlns:android="http://schemas.android.com/apk/res/android"
    android:layout_width="match_parent" android:layout_height="match_parent">
    <WebView android:id="@+id/webView"
        android:layout_width="match_parent" android:layout_height="match_parent"/>
    <LinearLayout android:layout_width="match_parent" android:layout_height="wrap_content"
        android:layout_gravity="bottom" android:orientation="horizontal"
        android:padding="8dp" android:background="#CC000000">
        <Button android:id="@+id/btnRewarded"
            android:layout_width="0dp" android:layout_height="wrap_content"
            android:layout_weight="1" android:text="🎁 Watch Ad"
            android:textColor="#FFFFFF" android:backgroundTint="#4CAF50" android:layout_marginEnd="4dp"/>
        <Button android:id="@+id/btnInterstitial"
            android:layout_width="0dp" android:layout_height="wrap_content"
            android:layout_weight="1" android:text="📺 Show Ad"
            android:textColor="#FFFFFF" android:backgroundTint="#2196F3" android:layout_marginStart="4dp"/>
    </LinearLayout>{LOADING_OVERLAY_XML}{PERMISSION_OVERLAY_XML}
</FrameLayout>
"""


def make_layout_startapp():
    return f"""<?xml version="1.0" encoding="utf-8"?>
<FrameLayout xmlns:android="http://schemas.android.com/apk/res/android"
    android:layout_width="match_parent" android:layout_height="match_parent">
    <LinearLayout
        android:layout_width="match_parent" android:layout_height="match_parent"
        android:orientation="vertical">
        <WebView android:id="@+id/webView"
            android:layout_width="match_parent" android:layout_height="0dp" android:layout_weight="1"/>
        <FrameLayout android:id="@+id/bannerLayout"
            android:layout_width="match_parent" android:layout_height="wrap_content"/>
        <LinearLayout android:layout_width="match_parent" android:layout_height="wrap_content"
            android:orientation="horizontal" android:padding="8dp" android:background="#CC000000">
            <Button android:id="@+id/btnRewarded"
                android:layout_width="0dp" android:layout_height="wrap_content"
                android:layout_weight="1" android:text="🎁 Watch Ad"
                android:textColor="#FFFFFF" android:backgroundTint="#4CAF50" android:layout_marginEnd="4dp"/>
            <Button android:id="@+id/btnInterstitial"
                android:layout_width="0dp" android:layout_height="wrap_content"
                android:layout_weight="1" android:text="📺 Show Ad"
                android:textColor="#FFFFFF" android:backgroundTint="#FF6B35" android:layout_marginStart="4dp"/>
        </LinearLayout>
    </LinearLayout>{LOADING_OVERLAY_XML}{PERMISSION_OVERLAY_XML}
</FrameLayout>
"""


def make_layout_admob():
    # StartApp wale layout jaisa hi structure (webview + banner slot + 2 buttons) —
    # AdMob ko bhi banner ke liye ek FrameLayout chahiye.
    return f"""<?xml version="1.0" encoding="utf-8"?>
<FrameLayout xmlns:android="http://schemas.android.com/apk/res/android"
    android:layout_width="match_parent" android:layout_height="match_parent">
    <LinearLayout
        android:layout_width="match_parent" android:layout_height="match_parent"
        android:orientation="vertical">
        <WebView android:id="@+id/webView"
            android:layout_width="match_parent" android:layout_height="0dp" android:layout_weight="1"/>
        <FrameLayout android:id="@+id/bannerLayout"
            android:layout_width="match_parent" android:layout_height="wrap_content"
            android:gravity="center"/>
        <LinearLayout android:layout_width="match_parent" android:layout_height="wrap_content"
            android:orientation="horizontal" android:padding="8dp" android:background="#CC000000">
            <Button android:id="@+id/btnRewarded"
                android:layout_width="0dp" android:layout_height="wrap_content"
                android:layout_weight="1" android:text="🎁 Watch Ad"
                android:textColor="#FFFFFF" android:backgroundTint="#4CAF50" android:layout_marginEnd="4dp"/>
            <Button android:id="@+id/btnInterstitial"
                android:layout_width="0dp" android:layout_height="wrap_content"
                android:layout_weight="1" android:text="📺 Show Ad"
                android:textColor="#FFFFFF" android:backgroundTint="#EA4335" android:layout_marginStart="4dp"/>
        </LinearLayout>
    </LinearLayout>{LOADING_OVERLAY_XML}{PERMISSION_OVERLAY_XML}
</FrameLayout>
"""


def make_layout_appodeal():
    # AdMob/StartApp wale layout jaisa hi structure — bannerLayout FrameLayout ka
    # id khud Appodeal.setBannerViewId() mein diya jaata hai (Java code mein).
    return f"""<?xml version="1.0" encoding="utf-8"?>
<FrameLayout xmlns:android="http://schemas.android.com/apk/res/android"
    android:layout_width="match_parent" android:layout_height="match_parent">
    <LinearLayout
        android:layout_width="match_parent" android:layout_height="match_parent"
        android:orientation="vertical">
        <WebView android:id="@+id/webView"
            android:layout_width="match_parent" android:layout_height="0dp" android:layout_weight="1"/>
        <FrameLayout android:id="@+id/bannerLayout"
            android:layout_width="match_parent" android:layout_height="wrap_content"
            android:gravity="center"/>
        <LinearLayout android:layout_width="match_parent" android:layout_height="wrap_content"
            android:orientation="horizontal" android:padding="8dp" android:background="#CC000000">
            <Button android:id="@+id/btnRewarded"
                android:layout_width="0dp" android:layout_height="wrap_content"
                android:layout_weight="1" android:text="🎁 Watch Ad"
                android:textColor="#FFFFFF" android:backgroundTint="#4CAF50" android:layout_marginEnd="4dp"/>
            <Button android:id="@+id/btnInterstitial"
                android:layout_width="0dp" android:layout_height="wrap_content"
                android:layout_weight="1" android:text="📺 Show Ad"
                android:textColor="#FFFFFF" android:backgroundTint="#8B5CF6" android:layout_marginStart="4dp"/>
        </LinearLayout>
    </LinearLayout>{LOADING_OVERLAY_XML}{PERMISSION_OVERLAY_XML}
</FrameLayout>
"""


def make_layout_yandex():
    # AdMob wale layout jaisa hi structure — bannerLayout FrameLayout Yandex
    # BannerAdView ko hold karta hai.
    return f"""<?xml version="1.0" encoding="utf-8"?>
<FrameLayout xmlns:android="http://schemas.android.com/apk/res/android"
    android:layout_width="match_parent" android:layout_height="match_parent">
    <LinearLayout
        android:layout_width="match_parent" android:layout_height="match_parent"
        android:orientation="vertical">
        <WebView android:id="@+id/webView"
            android:layout_width="match_parent" android:layout_height="0dp" android:layout_weight="1"/>
        <FrameLayout android:id="@+id/bannerLayout"
            android:layout_width="match_parent" android:layout_height="wrap_content"
            android:gravity="center"/>
        <LinearLayout android:layout_width="match_parent" android:layout_height="wrap_content"
            android:orientation="horizontal" android:padding="8dp" android:background="#CC000000">
            <Button android:id="@+id/btnRewarded"
                android:layout_width="0dp" android:layout_height="wrap_content"
                android:layout_weight="1" android:text="🎁 Watch Ad"
                android:textColor="#FFFFFF" android:backgroundTint="#4CAF50" android:layout_marginEnd="4dp"/>
            <Button android:id="@+id/btnInterstitial"
                android:layout_width="0dp" android:layout_height="wrap_content"
                android:layout_weight="1" android:text="📺 Show Ad"
                android:textColor="#FFFFFF" android:backgroundTint="#FFCC00" android:layout_marginStart="4dp"/>
        </LinearLayout>
    </LinearLayout>{LOADING_OVERLAY_XML}{PERMISSION_OVERLAY_XML}
</FrameLayout>
"""


def make_strings(app_name):
    return f'<?xml version="1.0" encoding="utf-8"?>\n<resources>\n    <string name="app_name">{app_name}</string>\n</resources>\n'


def make_root_gradle():
    return """buildscript {
    repositories { google(); mavenCentral() }
    dependencies { classpath 'com.android.tools.build:gradle:8.5.2' }
}
allprojects { repositories { google(); mavenCentral() } }
task clean(type: Delete) { delete rootProject.buildDir }
"""


def make_app_gradle_unity(pkg, version=1):
    return f"""plugins {{ id 'com.android.application' }}
android {{
    namespace '{pkg}'
    compileSdk 35
    defaultConfig {{ applicationId "{pkg}"; minSdk 21; targetSdk 35; versionCode {version}; versionName "1.{version-1}" }}
    buildTypes {{
        debug {{ minifyEnabled false; shrinkResources false }}
        release {{ minifyEnabled true; shrinkResources true;  proguardFiles getDefaultProguardFile('proguard-android-optimize.txt'), 'proguard-rules.pro' }}
    }}
    compileOptions {{ sourceCompatibility JavaVersion.VERSION_1_8; targetCompatibility JavaVersion.VERSION_1_8 }}
}}
dependencies {{
    implementation 'androidx.appcompat:appcompat:1.6.1'
    // Unity Ads SDK bump: 4.9.2 → 4.20.0 (latest stable on Maven Central).
    // Note: Unity Game ID ka format SDK version se bilkul unrelated hai — chota
    // ya bada ID dono purani aur nayi SDK me equally chalte hain, ID Unity
    // Dashboard khud generate karta hai. Agar ads phir bhi nahi chal rahe the,
    // wajah SDK version nahi thi — lekin phir bhi upgrade kar diya hai kyunki
    // purani SDK Google Play "outdated SDK" policy flag deti hai.
    implementation 'com.unity3d.ads:unity-ads:4.20.0'
}}
"""


def make_app_gradle_startapp(pkg, version=1):
    return f"""plugins {{ id 'com.android.application' }}
android {{
    namespace '{pkg}'
    compileSdk 35
    defaultConfig {{ applicationId "{pkg}"; minSdk 21; targetSdk 35; versionCode {version}; versionName "1.{version-1}" }}
    buildTypes {{
        debug {{ minifyEnabled false; shrinkResources false }}
        release {{ minifyEnabled true; shrinkResources true;  proguardFiles getDefaultProguardFile('proguard-android-optimize.txt'), 'proguard-rules.pro' }}
    }}
    compileOptions {{ sourceCompatibility JavaVersion.VERSION_1_8; targetCompatibility JavaVersion.VERSION_1_8 }}
}}
dependencies {{
    implementation 'androidx.appcompat:appcompat:1.6.1'
    // 4.10.4 purana hai — Google Play "outdated SDK" policy flag bhi deta hai,
    // isliye 5.x line pe upgrade zaroori tha. Lekin "5.+" wildcard use karne se
    // Gradle khud hi latest 5.3.2 khainch leta hai jo compileSdk 37 maangta hai
    // (abhi AGP/SDK is machine pe utna naya nahi) — isi se build FAILED hota tha.
    // Isi wajah se abhi bhi 5.3.x pe nahi gaya — 5.2.6 pe bump kiya hai (Dec 2025
    // ka sabse latest patch jo 5.2.0 wali hi compileSdk requirement pe chalta
    // hai). Agar sach me 5.3.2 chahiye to compileSdk/AGP bhi upgrade karna hoga
    // — bata dena, wo alag se karunga taaki build phir se na tootey.
    implementation 'com.startapp:inapp-sdk:5.2.6'
}}
"""


def make_app_gradle_admob(pkg, version=1):
    return f"""plugins {{ id 'com.android.application' }}
android {{
    namespace '{pkg}'
    compileSdk 35
    // NOTE: play-services-ads:25.4.0 ki manifest khud minSdk 23 maangti hai
    // (Unity/StartApp minSdk 21 pe chalte hain, isliye sirf AdMob wale build.gradle
    // mein hi 23 rakha hai — "uses-sdk:minSdkVersion 21 cannot be smaller than 23"
    // wala manifest-merge error isi ki wajah se aata tha).
    defaultConfig {{ applicationId "{pkg}"; minSdk 23; targetSdk 35; versionCode {version}; versionName "1.{version-1}" }}
    buildTypes {{
        debug {{ minifyEnabled false; shrinkResources false }}
        release {{ minifyEnabled true; shrinkResources true;  proguardFiles getDefaultProguardFile('proguard-android-optimize.txt'), 'proguard-rules.pro' }}
    }}
    compileOptions {{ sourceCompatibility JavaVersion.VERSION_1_8; targetCompatibility JavaVersion.VERSION_1_8 }}
}}
dependencies {{
    implementation 'androidx.appcompat:appcompat:1.6.1'
    // Google Mobile Ads SDK — naya/current stable line (25.x). Ye wahi SDK hai jo
    // AdMob console khud recommend karta hai; agar future mein aur naya version aa
    // jaaye to bas ye version number badal dena, baaki code same rahega.
    implementation 'com.google.android.gms:play-services-ads:25.4.0'
}}
"""


def make_app_gradle_appodeal(pkg):
    return f"""plugins {{ id 'com.android.application' }}
android {{
    namespace '{pkg}'
    compileSdk 35
    defaultConfig {{ applicationId "{pkg}"; minSdk 23; targetSdk 35; versionCode 1; versionName "1.0" }}
    buildTypes {{
        debug {{ minifyEnabled false; shrinkResources false }}
        release {{ minifyEnabled true; shrinkResources true;  proguardFiles getDefaultProguardFile('proguard-android-optimize.txt'), 'proguard-rules.pro' }}
    }}
    compileOptions {{ sourceCompatibility JavaVersion.VERSION_1_8; targetCompatibility JavaVersion.VERSION_1_8 }}
}}
repositories {{
    maven {{ url 'https://artifactory.appodeal.com/appodeal' }}
}}
dependencies {{
    implementation 'androidx.appcompat:appcompat:1.6.1'
    // Appodeal core SDK — khud ke andar AdMob/Meta/Unity/etc. sab networks ko
    // mediate karta hai isliye alag se un sabki dependency add karne ki zaroorat
    // nahi (basic package sirf apni khud ki demand deta hai; zyada fill chahiye
    // to Appodeal dashboard se extra mediation adapters bhi add ho sakte hain).
    implementation 'com.appodeal.ads:sdk:3.5.0'
}}
"""


def make_app_gradle_yandex(pkg):
    return f"""plugins {{ id 'com.android.application' }}
android {{
    namespace '{pkg}'
    compileSdk 35
    // Yandex Mobile Ads SDK 8.x officially maangta hai minSdk 21+ / compileSdk 35+
    // (docs: ads.yandex.com/helpcenter/en/dev/android/quick-start).
    defaultConfig {{ applicationId "{pkg}"; minSdk 21; targetSdk 35; versionCode 1; versionName "1.0" }}
    buildTypes {{
        debug {{ minifyEnabled false; shrinkResources false }}
        release {{ minifyEnabled true; shrinkResources true;  proguardFiles getDefaultProguardFile('proguard-android-optimize.txt'), 'proguard-rules.pro' }}
    }}
    compileOptions {{ sourceCompatibility JavaVersion.VERSION_1_8; targetCompatibility JavaVersion.VERSION_1_8 }}
}}
dependencies {{
    implementation 'androidx.appcompat:appcompat:1.6.1'
    // Yandex Advertising Network / Yandex Ads Boost SDK. Version yahan pin ki
    // hai — future me naya major aaye to bas number badalna, code same rahega
    // jab tak Yandex khud API rename na kare.
    implementation 'com.yandex.android:mobileads:8.2.0'
}}
"""


def make_gradle_properties():
    return ("android.useAndroidX=true\nandroid.enableJetifier=true\n"
            "org.gradle.jvmargs=-Xmx2048m\n"
            "org.gradle.parallel=true\norg.gradle.caching=true\norg.gradle.configureondemand=true\n")


def make_settings(app_name):
    return f'rootProject.name = "{sanitize(app_name)}"\ninclude \':app\'\n'


def make_proguard(network="unity"):
    base = "-keep class com.unity3d.** { *; }\n-keep interface com.unity3d.** { *; }\n"
    if network == "startapp":
        base = "-keep class com.startapp.** { *; }\n-dontwarn com.startapp.**\n"
    elif network == "admob":
        base = ("-keep class com.google.android.gms.ads.** { *; }\n"
                "-dontwarn com.google.android.gms.ads.**\n")
    elif network == "appodeal":
        base = ("-keep class com.appodeal.** { *; }\n-dontwarn com.appodeal.**\n"
                "-keep class com.explorestack.** { *; }\n-dontwarn com.explorestack.**\n")
    elif network == "yandex":
        base = ("-keep class com.yandex.mobile.ads.** { *; }\n-dontwarn com.yandex.mobile.ads.**\n"
                "-keep class com.yandex.mobile.ads.impl.** { *; }\n")
    # WebView JS bridge (window.NativeAds.showRewarded/showInterstitial) methods
    # must survive minification, warna custom website buttons kaam karna band kar dete.
    base += "-keepclassmembers class * {\n    @android.webkit.JavascriptInterface <methods>;\n}\n"
    return base


def make_workflow(app_name):
    safe = sanitize(app_name)
    return f"""name: Build APK
on:
  push:
    branches: [ main ]
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Set up JDK 17
        uses: actions/setup-java@v4
        with:
          java-version: '17'
          distribution: 'temurin'
      - name: Setup Gradle
        uses: gradle/actions/setup-gradle@v4
        with:
          gradle-version: '8.7'
      - name: Build Debug APK
        run: gradle assembleDebug --no-daemon --parallel --build-cache
      - name: Upload APK
        uses: actions/upload-artifact@v4
        with:
          name: {safe}-debug
          path: app/build/outputs/apk/debug/app-debug.apk
          retention-days: 7
"""


# ── GitHub: single atomic commit ─────────────────────────────────────────────

def commit_all_files(files, message, binary_files=None):
    ref_resp, ref_status = gh("GET", f"/repos/{GITHUB_OWNER}/{GITHUB_REPO}/git/ref/heads/main")
    parents = [ref_resp["object"]["sha"]] if ref_status == 200 else []

    tree_items = [{"path": p, "mode": "100644", "type": "blob", "content": c}
                  for p, c in files.items()]

    for p, raw in (binary_files or {}).items():
        sha = create_blob(raw)
        if sha:
            tree_items.append({"path": p, "mode": "100644", "type": "blob", "sha": sha})

    tree_body = {"tree": tree_items}
    tree_resp, ts = gh("POST", f"/repos/{GITHUB_OWNER}/{GITHUB_REPO}/git/trees", tree_body)
    if ts not in (200, 201): return False, f"tree create failed: {tree_resp}"

    commit_body = {"message": message, "tree": tree_resp["sha"]}
    if parents: commit_body["parents"] = parents
    commit_resp, cs = gh("POST", f"/repos/{GITHUB_OWNER}/{GITHUB_REPO}/git/commits", commit_body)
    if cs not in (200, 201): return False, f"commit create failed: {commit_resp}"
    new_sha = commit_resp["sha"]

    if parents:
        _, rs = gh("PATCH", f"/repos/{GITHUB_OWNER}/{GITHUB_REPO}/git/refs/heads/main", {"sha": new_sha, "force": False})
    else:
        _, rs = gh("POST", f"/repos/{GITHUB_OWNER}/{GITHUB_REPO}/git/refs", {"ref": "refs/heads/main", "sha": new_sha})
    if rs not in (200, 201): return False, f"ref update failed ({rs})"
    return True, new_sha


def ensure_repo_exists():
    _, status = gh("GET", f"/repos/{GITHUB_OWNER}/{GITHUB_REPO}")
    if status == 404:
        gh("POST", "/user/repos", {"name": GITHUB_REPO, "private": False,
                                    "auto_init": False, "description": "APK Builder"})


def push_project(app_name, pkg, network, ad_id, content_type, content_value,
                 ad_types, auto_show, test_mode=False, icon_url="", permissions=None,
                 admob_ids=None, host="", app_version=1, icon_base64="", enable_push=False):
    ensure_repo_exists()
    pkg_path = pkg.replace(".", "/")

    has_rewarded     = "rewarded"     in ad_types
    has_interstitial = "interstitial" in ad_types
    has_banner       = "banner"       in ad_types
    has_rewarded_interstitial = "rewarded_interstitial" in ad_types
    has_app_open              = "app_open"              in ad_types

    # User ne jitni bhi permissions select ki hain — koi limit nahi, jitni bhi
    # aayi hain sab resolve ho ke manifest + runtime gate dono mein chali jaati hain.
    resolved_perms = resolve_permissions(permissions)

    # Push: POST_NOTIFICATIONS SIRF manifest mein jaati hai (make_manifest mein enable_push=True
    # se auto-add hoti hai) — runtime blocking gate mein NAHI jaati taaki app seedha khule.
    push_key       = sanitize(pkg)                             if enable_push        else ""
    push_check_url = f"{host}/api/push-check/{push_key}"      if enable_push and host else ""
    push_send_url  = f"{host}/api/push/{push_key}"            if enable_push and host else ""

    admob_app_id = None

    if network == "unity":
        main_java  = make_main_activity_unity(pkg, ad_id, content_type, content_value,
                                              has_rewarded, has_interstitial, auto_show, test_mode,
                                              permissions=resolved_perms, host=host, app_version=app_version)
        app_gradle = make_app_gradle_unity(pkg, version=app_version)
        layout     = make_layout_unity()
        layout_key = "app/src/main/res/layout/activity_main.xml"
    elif network == "admob":
        ids = admob_ids or {}
        admob_app_id = ids.get("app_id", "")
        main_java  = make_main_activity_admob(pkg, admob_app_id,
                                              ids.get("banner", ""), ids.get("interstitial", ""),
                                              ids.get("rewarded", ""), content_type, content_value,
                                              has_banner, has_interstitial, has_rewarded, auto_show,
                                              test_mode, permissions=resolved_perms,
                                              rewarded_interstitial_id=ids.get("rewarded_interstitial", ""),
                                              app_open_id=ids.get("app_open", ""),
                                              has_rewarded_interstitial=has_rewarded_interstitial,
                                              has_app_open=has_app_open, host=host, app_version=app_version)
        app_gradle = make_app_gradle_admob(pkg, version=app_version)
        layout     = make_layout_admob()
        layout_key = "app/src/main/res/layout/activity_main_admob.xml"
    elif network == "appodeal":
        main_java  = make_main_activity_appodeal(pkg, ad_id, content_type, content_value,
                                                 has_banner, has_interstitial, has_rewarded, auto_show,
                                                 test_mode, permissions=resolved_perms)
        app_gradle = make_app_gradle_appodeal(pkg)
        layout     = make_layout_appodeal()
        layout_key = "app/src/main/res/layout/activity_main_appodeal.xml"
    elif network == "yandex":
        ids = admob_ids or {}
        main_java  = make_main_activity_yandex(pkg, ids.get("banner", ""), ids.get("interstitial", ""),
                                               ids.get("rewarded", ""), content_type, content_value,
                                               has_banner, has_interstitial, has_rewarded, auto_show,
                                               test_mode, permissions=resolved_perms)
        app_gradle = make_app_gradle_yandex(pkg)
        layout     = make_layout_yandex()
        layout_key = "app/src/main/res/layout/activity_main_yandex.xml"
    else:  # startapp — network ki koi aur value (typo/unknown) bhi yahin fallback hoti hai
        main_java  = make_main_activity_startapp(pkg, ad_id, content_type, content_value,
                                                 has_banner, has_interstitial, has_rewarded, auto_show,
                                                 test_mode, permissions=resolved_perms, host=host, app_version=app_version)
        app_gradle = make_app_gradle_startapp(pkg, version=app_version)
        layout     = make_layout_startapp()
        layout_key = "app/src/main/res/layout/activity_main_startapp.xml"

    # Offline resilience (URL-mode WebView cache) — sab networks ke liye common
    main_java = inject_offline_resilience(main_java)
    # Push notification polling — sirf jab user ne ON kiya ho
    if enable_push:
        main_java = inject_push_feature(main_java, push_key, push_check_url)

    # App icon: pehle upload kiya hua image (icon_base64) use hota hai — warna
    # icon_url se, warna (website URL wale content ke liye) uske favicon se
    icon_files = None
    icon_bytes = None
    if icon_base64:
        try:
            b64_data = icon_base64.split(",", 1)[-1] if "," in icon_base64 else icon_base64
            icon_bytes = base64.b64decode(b64_data)
        except Exception:
            icon_bytes = None
    if not icon_bytes:
        icon_bytes = fetch_icon_bytes(icon_url, content_value if content_type == "url" else None)
    if icon_bytes:
        icon_files = build_icon_files(icon_bytes)

    files = {
        "build.gradle":                         make_root_gradle(),
        "settings.gradle":                      make_settings(app_name),
        "gradle.properties":                    make_gradle_properties(),
        "app/build.gradle":                     app_gradle,
        "app/proguard-rules.pro":               make_proguard(network),
        "app/src/main/AndroidManifest.xml":     make_manifest(pkg, app_name, network, has_icon=bool(icon_files),
                                                               extra_permissions=resolved_perms,
                                                               admob_app_id=admob_app_id,
                                                               enable_push=enable_push),
        layout_key:                              layout,
        "app/src/main/res/values/strings.xml":  make_strings(app_name),
        f"app/src/main/java/{pkg_path}/MainActivity.java": main_java,
        ".github/workflows/build.yml":          make_workflow(app_name),
    }
    # Push ON ho to PushCheckReceiver.java bhi push karo (background alarm + notification)
    if enable_push and push_check_url:
        files[f"app/src/main/java/{pkg_path}/PushCheckReceiver.java"] = \
            make_push_receiver_java(pkg, push_check_url)
    # HTML se banaya gaya app ho (URL nahi) to uska poora content assets/index.html
    # mein jaata hai — MainActivity ab file:///android_asset/index.html load karta
    # hai, seedha string ke andar nahi — isliye app bina internet ke bhi khulega.
    if content_type != "url" and content_value:
        files["app/src/main/assets/index.html"] = content_value
    return commit_all_files(files, f"Build: {app_name}", binary_files=icon_files)


# ══════════════════════════════════════════════════════════════════════════════
#  ROUTES
# ══════════════════════════════════════════════════════════════════════════════

@app.route("/")
def index():
    host = request.host_url.rstrip("/")
    # Permission catalog ko frontend ko JSON ke through bhejte hain — isse
    # backend hi single source of truth rehta hai, list kahin bhi duplicate nahi hoti.
    permissions_json = json.dumps(PERMISSIONS)
    return render_template("index.html", github_owner=GITHUB_OWNER,
                           github_repo=GITHUB_REPO, host=host,
                           permissions_json=permissions_json)


@app.route("/api/permissions")
def api_permissions():
    """Poori permission catalog JSON mein — frontend isse fetch bhi kar sakta hai."""
    return jsonify({"success": True, "permissions": PERMISSIONS})


@app.route("/build", methods=["POST"])
def build():
    if not GITHUB_TOKEN or not GITHUB_OWNER:
        return jsonify({"success": False, "error": "Server config missing"}), 500

    d             = request.json or {}
    app_name      = d.get("app_name", "").strip()
    pkg           = d.get("package_name", "").strip()
    network       = d.get("network", "unity")          # "unity" | "startapp" | "admob" | "appodeal"
    ad_id         = d.get("ad_id", "").strip()         # Unity Game ID / StartApp App ID / Appodeal App Key
    content_type  = d.get("content_type", "url")
    content_value = d.get("content_value", "").strip()
    ad_types      = d.get("ad_types", ["rewarded", "interstitial"])
    auto_show     = bool(d.get("auto_show", False))
    test_mode     = bool(d.get("test_mode", False))
    icon_url      = d.get("icon_url", "").strip()
    icon_base64   = d.get("icon_base64", "").strip()   # data:image/png;base64,... — file upload se
    update_url    = d.get("update_url", "").strip()   # naye version ka download link (rebuild ke waqt)
    # Permissions: "Request Permissions" toggle ON hone par hi ye list use hoti hai —
    # jitni bhi permission select ki hain (koi limit nahi), sab yahan se aati hain.
    request_perms = bool(d.get("request_permissions", False))
    permissions   = d.get("permissions", []) if request_perms else []
    enable_push   = bool(d.get("enable_push", False))

    # AdMob ke liye single "ad_id" kaafi nahi hai — App ID (manifest ke liye) +
    # har selected ad format (5 formats tak) ki apni alag Ad Unit ID chahiye.
    admob_ids = None
    if network == "admob":
        admob_ids = {
            "app_id":                d.get("admob_app_id", "").strip(),
            "banner":                d.get("admob_banner_id", "").strip(),
            "interstitial":          d.get("admob_interstitial_id", "").strip(),
            "rewarded":              d.get("admob_rewarded_id", "").strip(),
            "rewarded_interstitial": d.get("admob_rewarded_interstitial_id", "").strip(),
            "app_open":              d.get("admob_app_open_id", "").strip(),
        }
        # Test Mode ON = hamesha Google ke official test IDs use karo (chahe user
        # ne kuch bhi diya ho) — StartApp wale "setTestAdsEnabled" pattern jaisa hi,
        # guaranteed fill milta hai testing ke liye.
        if test_mode:
            admob_ids = dict(ADMOB_TEST_IDS)

    # Yandex bhi AdMob jaisa hi hai — ek app-level ID nahi, har selected format
    # (banner/interstitial/rewarded) ki apni alag Ad Unit ID (R-M-XXXXXX-Y)
    # Yandex Ads console se leni hoti hai. Reuses the same admob_ids dict shape
    # (push_project/make_main_activity_yandex read "banner"/"interstitial"/"rewarded").
    if network == "yandex":
        admob_ids = {
            "banner":       d.get("yandex_banner_id", "").strip(),
            "interstitial": d.get("yandex_interstitial_id", "").strip(),
            "rewarded":     d.get("yandex_rewarded_id", "").strip(),
        }
        if test_mode:
            admob_ids = {"banner": "demo-banner-yandex",
                         "interstitial": "demo-interstitial-yandex",
                         "rewarded": "demo-rewarded-yandex"}

    errors = []
    if not app_name:         errors.append("App name required")
    if not valid_pkg(pkg):   errors.append("Valid package name required (e.g. com.company.app)")
    if network == "admob":
        if not admob_ids["app_id"]:
            errors.append("AdMob App ID required")
        for t in ADMOB_AD_TYPES:
            if t in ad_types and not admob_ids.get(t):
                errors.append(f"AdMob {t} Ad Unit ID required")
    elif network == "yandex":
        for t in ("banner", "interstitial", "rewarded"):
            if t in ad_types and not admob_ids.get(t):
                errors.append(f"Yandex {t} Ad Unit ID required")
    else:
        if not ad_id:         errors.append("Ad Network ID required")
    if not content_value:    errors.append("URL ya HTML required")
    if content_type == "url" and content_value and not content_value.startswith(("http://", "https://")):
        errors.append("URL https:// se shuru karo")
    if not ad_types:         errors.append("Ek ad type select karo")

    # ── Force-update versioning ──────────────────────────────────────────────
    # Isi package name se pehle bhi build ho chuka ho to version apne aap +1 ho
    # jaata hai, aur us case mein "New App Link" (update_url) dena zaroori hai —
    # taaki purane build ke andar laga hua checkForUpdate() usko utha sake aur
    # user ko force-update popup dikha sake.
    prev = APP_REGISTRY.get(pkg)
    is_rebuild  = bool(prev)
    app_version = (prev["version"] + 1) if prev else 1
    if is_rebuild and not update_url:
        errors.append("Ye package name pehle se ban chuka hai (v" + str(prev["version"]) +
                       ") — naya 'Update Link' (naye APK/app ka download URL) dalo, taaki purana version usse update ho sake")
    if update_url and not update_url.startswith(("http://", "https://")):
        errors.append("Update Link https:// se shuru hona chahiye")

    if errors:
        return jsonify({"success": False, "error": " | ".join(errors)}), 400

    host = request.host_url.rstrip("/")
    ok, result = push_project(app_name, pkg, network, ad_id,
                              content_type, content_value,
                              ad_types, auto_show, test_mode, icon_url,
                              permissions=permissions, admob_ids=admob_ids,
                              host=host, app_version=app_version,
                              icon_base64=icon_base64, enable_push=enable_push)
    if not ok:
        return jsonify({"success": False, "error": f"GitHub push failed: {result}"}), 500

    # Permissions guide .txt + push API links (response ke liye — build 100% ho
    # chuka hai, ye sirf informational text hai, dobara wahi resolve karte hain)
    resolved_perms_for_guide = resolve_permissions(permissions)
    push_key_r       = sanitize(pkg) if enable_push else ""
    push_send_url_r  = f"{host}/api/push/{push_key_r}"        if enable_push else ""
    push_check_url_r = f"{host}/api/push-check/{push_key_r}"  if enable_push else ""
    permissions_guide_txt = make_permissions_guide(app_name, pkg, resolved_perms_for_guide,
                                                    enable_push=enable_push,
                                                    push_send_url=push_send_url_r,
                                                    push_check_url=push_check_url_r)

    # Registry save sirf successful push ke baad — taaki failed build se version
    # waste na ho. update_url na diya ho (fresh v1 build) to purana update_url
    # (agar kisi wajah se maujood ho) hi retain karte hain.
    APP_REGISTRY[pkg] = {
        "version": app_version,
        "update_url": update_url or (prev or {}).get("update_url", ""),
        "app_name": app_name,
    }
    save_registry(APP_REGISTRY)

    # Custom ad snippets for HTML content — same JS/URL bridge works for both networks now
    has_rewarded     = "rewarded"     in ad_types
    has_interstitial = "interstitial" in ad_types
    accent = "#4CAF50" if network == "unity" else "#4CAF50"
    r_btn = ('<a href="ads://show_rewarded" style="display:inline-block;padding:12px 20px;'
              f'background:{accent};color:#fff;border-radius:8px;text-decoration:none;font-weight:bold;">'
              '🎁 Watch Ad for Reward</a>') if has_rewarded else ""
    i_btn = ('<a href="ads://show_interstitial" style="display:inline-block;padding:12px 20px;'
              'background:#2196F3;color:#fff;border-radius:8px;text-decoration:none;font-weight:bold;">'
              '📺 Show Ad</a>') if has_interstitial else ""
    js_r  = "window.NativeAds.showRewarded()"
    js_i  = "window.NativeAds.showInterstitial()"

    return jsonify({
        "success":      True,
        "commit_sha":   result,
        "actions_url":  f"https://github.com/{GITHUB_OWNER}/{GITHUB_REPO}/actions",
        "repo_url":     f"https://github.com/{GITHUB_OWNER}/{GITHUB_REPO}",
        "message":      f"✅ '{app_name}' push ho gaya! (Version {app_version}" +
                         (f" — purane version {prev['version']} ke users ko update popup dikhega)" if is_rebuild else ")"),
        "version":      app_version,
        "is_update":    is_rebuild,
        "permissions_guide_txt": permissions_guide_txt,
        "enable_push":      enable_push,
        "push_send_url":    push_send_url_r,
        "push_check_url":   push_check_url_r,
        "snippets": {
            "rewarded_btn":     r_btn,
            "interstitial_btn": i_btn,
            "js_rewarded":      js_r,
            "js_interstitial":  js_i,
        }
    })


# ── Custom Ad API ────────────────────────────────────────────────────────────

@app.route("/api/generate", methods=["POST"])
def api_generate():
    d        = request.json or {}
    game_id  = d.get("game_id", "").strip()
    network  = d.get("network", "unity")
    ad_types = d.get("ad_types", ["rewarded", "interstitial"])
    if not game_id:
        return jsonify({"success": False, "error": "Game/App ID required"}), 400
    if not ad_types:
        return jsonify({"success": False, "error": "Kam se kam ek ad type select karo"}), 400

    has_r  = "rewarded"              in ad_types
    has_i  = "interstitial"          in ad_types
    has_b  = "banner"                in ad_types
    has_ri = "rewarded_interstitial" in ad_types
    has_ao = "app_open"              in ad_types

    api_key = uuid.uuid4().hex[:24]
    save_ad_session(api_key, {"game_id": game_id, "network": network, "ad_types": ad_types})
    host = request.host_url.rstrip("/")
    endpoint = f"{host}/api/show/{api_key}"

    # Sirf jo ad type(s) tick kiye hain unhi ke liye JS function / button / URL bhejo —
    # 1 tick = 1 kaam kare, 2 tick = 2 kaam kare, sab tick = sab sahi se fit ho jaayein.
    js_funcs, js_buttons, url_links, test_buttons, test_urls = [], [], [], [], []

    if has_r:
        js_funcs.append("""function showRewarded() {
  fetch('""" + endpoint + """?type=rewarded', {method:'POST'})
    .then(r=>r.json())
    .then(d=>{ if(d.success && window.NativeAds) window.NativeAds.showRewarded(); });
}""")
        js_buttons.append('<button onclick="showRewarded()">🎁 Watch Ad for Reward</button>')
        url_links.append('<a href="ads://show_rewarded">🎁 Watch Ad for Reward</a>')
        test_buttons.append('<button class="btn" style="background:#4CAF50;color:#fff" onclick="showRewarded()">🎁 Watch Rewarded Ad</button>')
        test_urls.append('<a href="ads://show_rewarded" class="btn" style="background:#7c3aed;color:#fff">🎁 Rewarded (URL)</a>')

    if has_i:
        js_funcs.append("""function showInterstitial() {
  fetch('""" + endpoint + """?type=interstitial', {method:'POST'})
    .then(r=>r.json())
    .then(d=>{ if(d.success && window.NativeAds) window.NativeAds.showInterstitial(); });
}""")
        js_buttons.append('<button onclick="showInterstitial()">📺 Show Ad</button>')
        url_links.append('<a href="ads://show_interstitial">📺 Show Ad</a>')
        test_buttons.append('<button class="btn" style="background:#2196F3;color:#fff" onclick="showInterstitial()">📺 Show Interstitial</button>')
        test_urls.append('<a href="ads://show_interstitial" class="btn" style="background:#0891b2;color:#fff">📺 Interstitial (URL)</a>')

    if has_ri:
        js_funcs.append("""function showRewardedInterstitial() {
  fetch('""" + endpoint + """?type=rewarded_interstitial', {method:'POST'})
    .then(r=>r.json())
    .then(d=>{ if(d.success && window.NativeAds) window.NativeAds.showRewardedInterstitial(); });
}""")
        js_buttons.append('<button onclick="showRewardedInterstitial()">🎬 Show Rewarded Interstitial</button>')
        url_links.append('<a href="ads://show_rewarded_interstitial">🎬 Show Rewarded Interstitial</a>')
        test_buttons.append('<button class="btn" style="background:#a855f7;color:#fff" onclick="showRewardedInterstitial()">🎬 Rewarded Interstitial</button>')
        test_urls.append('<a href="ads://show_rewarded_interstitial" class="btn" style="background:#6d28d9;color:#fff">🎬 Rewarded Inter. (URL)</a>')

    auto_note = ""
    notes = []
    if has_b:
        notes.append("📰 Banner ad koi button/JS nahi maangta — app ke andar WebView ke upar/niche apne aap dikhta rehta hai.")
    if has_ao:
        notes.append("🚪 App Open ad koi button/JS nahi maangta — app open/foreground hote hi apne aap dikhta hai.")
    if notes:
        auto_note = "\n<!-- " + " ".join(notes) + " -->"

    # Native app (built APK ke andar ka WebView) ye function ko seedha call karta
    # hai jab bhi real ad SDK se koi event aata hai — load/show/reward/close/fail.
    # Ye is page ke JS se KHUD trigger NAHI ho sakta (koi "fake" function call ya
    # console se spoof nahi ho sakta) kyunki native Java code hi isko call karta
    # hai, wo bhi sirf tab jab ad network (Unity/AdMob/StartApp/Appodeal/Yandex)
    # apna asli SDK callback fire kare. Isliye "rewarded" event pe bharosa karke
    # seedha coins/lives/unlock de sakte ho — user isko scam/bypass nahi kar sakta.
    event_snippet = """// Real ad events yahan aate hain (native app khud call karta hai — spoof-proof):
window.onNativeAdEvent = function(event, adType) {
  // event  = "loaded" | "shown" | "rewarded" | "closed" | "failed"
  // adType = "rewarded" | "interstitial" | "rewarded_interstitial" | "app_open"
  console.log("[Ads]", adType, "->", event);

  if (event === "loaded")   { /* ad ready hai, button enable kar sakte ho */ }
  if (event === "shown")    { /* ad screen pe dikhna shuru hua */ }
  if (event === "rewarded") {
    // ✅ User ne PURA ad dekh liya — YAHIN reward do (coins/lives/unlock waghera).
    // Sirf yahi jagah trust karo reward dene ke liye — kahin aur nahi.
  }
  if (event === "closed")   { /* user beech mein cut kar gaya, ya ad khatam ho ke band hui */ }
  if (event === "failed")   { /* ad load/show nahi ho payi */ }
};"""

    snippet = "<!-- Copy this into your HTML -->\n<script>\n" + event_snippet + "\n\n" + "\n\n".join(js_funcs) + \
        "\n</script>\n\n<!-- Paste onclick on ANY button in your HTML -->\n" + \
        "\n".join(js_buttons) + auto_note

    url_snippet = "<!-- OR use URL bridge — no JS needed! -->\n" + "\n".join(url_links) + auto_note

    auto_test_note = ""
    if notes:
        auto_test_note = "\n".join(f'<p style="color:#888;margin-top:10px">{n}</p>' for n in notes)

    test_html = f"""<!DOCTYPE html>
<html><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Ad Test</title>
<script>
{event_snippet}

// Test page pe events live dikhane ke liye (asli app mein ye zaroori nahi):
(function() {{
  var orig = window.onNativeAdEvent;
  window.onNativeAdEvent = function(event, adType) {{
    orig(event, adType);
    var log = document.getElementById('eventLog');
    if (log) {{
      var line = document.createElement('div');
      var color = event === 'rewarded' ? '#4CAF50' : (event === 'failed' ? '#f44336' : '#aaa');
      line.style.color = color;
      line.textContent = new Date().toLocaleTimeString() + '  ' + adType + '  →  ' + event;
      log.prepend(line);
    }}
  }};
}})();

{chr(10).join(js_funcs)}
</script>
<style>body{{font-family:sans-serif;text-align:center;padding:40px;background:#111;color:#fff}}
.btn{{display:inline-block;margin:10px;padding:14px 28px;border-radius:10px;font-size:16px;font-weight:bold;text-decoration:none;cursor:pointer;border:none;}}
#eventLog{{text-align:left;max-width:480px;margin:20px auto;background:#000;border-radius:8px;padding:12px;
font-family:monospace;font-size:13px;max-height:200px;overflow-y:auto;}}
</style></head><body>
<h2>Ad Test Page</h2>
{chr(10).join(test_buttons)}
{auto_test_note}
<p style="color:#666;font-size:13px;margin-top:20px">⚠️ Ye events (load/show/reward) sirf tab dikhenge jab is page ko
apne built APK ke WebView ke andar khola jaaye — normal desktop browser mein sirf trigger fetch hoga, real SDK
callback nahi aayega.</p>
<div id="eventLog"><div style="color:#666">Ad events yahan live dikhenge...</div></div>
<hr style="border-color:#333;margin:30px 0">
<p style="color:#888">URL Bridge (no JS needed):</p>
{chr(10).join(test_urls)}
</body></html>"""

    return jsonify({
        "success": True, "api_key": api_key,
        "endpoint": endpoint, "network": network,
        "game_id": game_id, "ad_types": ad_types,
        "js_snippet": snippet,
        "url_snippet": url_snippet,
        "test_html": test_html,
    })


@app.route("/api/show/<api_key>", methods=["POST", "GET", "OPTIONS"])
def api_show(api_key):
    if request.method == "OPTIONS":
        r = jsonify({})
        r.headers["Access-Control-Allow-Origin"]  = "*"
        r.headers["Access-Control-Allow-Methods"] = "GET,POST,OPTIONS"
        r.headers["Access-Control-Allow-Headers"] = "Content-Type"
        return r
    s = get_ad_session(api_key)
    if not s:
        return jsonify({"success": False, "error": "Invalid API key"}), 404
    ad_type = request.args.get("type", "rewarded")
    if ad_type not in s["ad_types"]:
        r = jsonify({"success": False,
                     "error": f"'{ad_type}' is tick nahi kiya tha jab API banaya tha"})
        r.headers["Access-Control-Allow-Origin"] = "*"
        return r, 400
    r = jsonify({"success": True, "ad_type": ad_type, "network": s["network"],
                 "game_id": s["game_id"], "message": f"{ad_type} ad trigger sent"})
    r.headers["Access-Control-Allow-Origin"] = "*"
    return r


# ── Push Notification / Broadcast Message API (Firebase-backed) ─────────────
# Key = app ka sanitized package name. Koi bhi is URL pe GET/POST karke us
# package waali sab installed apps ko message bhej sakta hai — app poll karke
# uthata hai. Firebase se backed hone ki wajah se Render restart ho bhi jaaye
# to ye link kabhi band nahi hota.

@app.route("/api/push/<key>", methods=["GET", "POST", "OPTIONS"])
def api_push_send(key):
    if request.method == "OPTIONS":
        r = jsonify({})
        r.headers["Access-Control-Allow-Origin"]  = "*"
        r.headers["Access-Control-Allow-Methods"] = "GET,POST,OPTIONS"
        r.headers["Access-Control-Allow-Headers"] = "Content-Type"
        return r
    text = request.args.get("msg", "").strip()
    if not text and request.method == "POST":
        body = request.json if request.is_json else None
        text = (body or {}).get("message", "").strip() if body else ""
    if not text:
        r = jsonify({"success": False, "error": "Message khali hai — ?msg=... ya /api/push/<key>/<message> use karo"})
        r.headers["Access-Control-Allow-Origin"] = "*"
        return r, 400
    entry = push_send(sanitize(key), text)
    r = jsonify({"success": True, "sent": entry})
    r.headers["Access-Control-Allow-Origin"] = "*"
    return r


@app.route("/api/push/<key>/<path:message>", methods=["GET"])
def api_push_send_path(key, message):
    """Sabse aasan tareeka: link ke aakhir mein '/' laga ke seedha message likh
    do — browser mein khol do ya URL pe visit karo, message chala jaayega."""
    import urllib.parse as _up
    text = _up.unquote(message).strip()
    if not text:
        r = jsonify({"success": False, "error": "Message khali hai"})
        r.headers["Access-Control-Allow-Origin"] = "*"
        return r, 400
    entry = push_send(sanitize(key), text)
    r = jsonify({"success": True, "sent": entry})
    r.headers["Access-Control-Allow-Origin"] = "*"
    return r


@app.route("/api/push-check/<key>")
def api_push_check(key):
    """App is endpoint ko har ~20-25 sec mein poll karta hai."""
    msg = push_get(sanitize(key))
    r = jsonify({"success": True, "message": msg})
    r.headers["Access-Control-Allow-Origin"] = "*"
    return r


# ── Build status polling ──────────────────────────────────────────────────────

@app.route("/check-package")
def check_package():
    pkg = request.args.get("pkg", "").strip()
    return jsonify({"valid": valid_pkg(pkg)})


@app.route("/api/pkg-status")
def api_pkg_status():
    """Frontend ye call karke check karta hai ki ye package pehle se registry
    mein hai ya nahi — agar hai to 'Update Link' field mandatory dikha sake
    aur agla version number bata sake."""
    pkg = request.args.get("pkg", "").strip()
    info = APP_REGISTRY.get(pkg)
    if info:
        return jsonify({"exists": True, "current_version": info["version"],
                        "next_version": info["version"] + 1, "app_name": info.get("app_name", "")})
    return jsonify({"exists": False, "next_version": 1})


@app.route("/api/version/<path:pkg>")
def api_version(pkg):
    """Built APK ke andar ka checkForUpdate() ye endpoint hit karta hai. Public
    aur unauthenticated hai (installed app ko koi login nahi hota) — sirf
    version number + update link deta hai, kuch aur sensitive nahi."""
    info = APP_REGISTRY.get(pkg)
    if not info:
        return jsonify({"success": False}), 404
    return jsonify({"success": True, "version": info["version"],
                    "update_url": info.get("update_url", ""),
                    "app_name": info.get("app_name", "")})


@app.route("/find-run/<sha>")
def find_run(sha):
    resp, status = gh("GET", f"/repos/{GITHUB_OWNER}/{GITHUB_REPO}/actions/runs?head_sha={sha}")
    if status == 200 and resp.get("workflow_runs"):
        run = resp["workflow_runs"][0]
        return jsonify({"found": True, "run_id": run["id"],
                        "status": run["status"], "conclusion": run.get("conclusion"),
                        "html_url": run["html_url"]})
    return jsonify({"found": False})


@app.route("/run-status/<int:run_id>")
def run_status(run_id):
    resp, status = gh("GET", f"/repos/{GITHUB_OWNER}/{GITHUB_REPO}/actions/runs/{run_id}")
    if status != 200: return jsonify({"error": "not found"}), 404
    return jsonify({"status": resp["status"], "conclusion": resp.get("conclusion"),
                    "html_url": resp["html_url"]})


@app.route("/download/<int:run_id>")
def download(run_id):
    resp, status = gh("GET", f"/repos/{GITHUB_OWNER}/{GITHUB_REPO}/actions/runs/{run_id}/artifacts")
    if status != 200 or not resp.get("artifacts"):
        return "APK abhi nahi mila. Wait karo.", 404
    artifact = resp["artifacts"][0]
    req = urllib.request.Request(artifact["archive_download_url"])
    req.add_header("Authorization", f"token {GITHUB_TOKEN}")
    req.add_header("Accept", "application/vnd.github+json")
    try:
        with urllib.request.urlopen(req) as r:
            zip_bytes = r.read()
    except urllib.error.HTTPError as e:
        return f"Download failed: {e.code}", 500
    zf = zipfile.ZipFile(io.BytesIO(zip_bytes))
    apk_entry = next((n for n in zf.namelist() if n.endswith(".apk")), None)
    if not apk_entry: return "APK file nahi mili", 500
    apk_bytes = zf.read(apk_entry)
    filename  = f"{sanitize(artifact['name'])}.apk"
    return Response(apk_bytes, mimetype="application/vnd.android.package-archive",
                    headers={"Content-Disposition": f'attachment; filename="{filename}"'})


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port, debug=False)
