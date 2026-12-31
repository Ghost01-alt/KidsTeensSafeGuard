package com.kidsteenssafeguard.app;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.util.Locale;

/** Talks to the parent website. */
public final class Api {
    public static final String SERVER = "https://kidsteens-safeguard.kidsteenssafeguard.workers.dev";
    private static final String UA = "KidsTeensSafeGuard-Android/2.1.0";

    private Api() {}

    public static final class ApiException extends Exception {
        public final int status;
        ApiException(String m, int status) { super(m); this.status = status; }
    }

    public static String normalizeKey(String key) {
        if (key == null) return "";
        return key.replaceAll("[\\s\\-\\u2010-\\u2015_]", "").toUpperCase(Locale.ROOT);
    }

    public static boolean looksLikeKey(String key) {
        return normalizeKey(key).matches("(KTSG)?[A-Z0-9]{12}");
    }

    static JSONObject request(String method, String path, JSONObject body, String token) throws ApiException {
        HttpURLConnection c = null;
        try {
            c = (HttpURLConnection) new URL(SERVER + path).openConnection();
            c.setConnectTimeout(12000);
            c.setReadTimeout(12000);
            c.setRequestMethod(method);
            c.setRequestProperty("Accept", "application/json");
            c.setRequestProperty("User-Agent", UA);
            c.setRequestProperty("X-App-Version", Store.APP_VERSION);
            if (token != null && !token.isEmpty()) c.setRequestProperty("Authorization", "Bearer " + token);
            if (body != null) {
                c.setDoOutput(true);
                c.setRequestProperty("Content-Type", "application/json; charset=utf-8");
                OutputStream out = c.getOutputStream();
                out.write(body.toString().getBytes("UTF-8"));
                out.close();
            }
            int code = c.getResponseCode();
            InputStream in = code >= 400 ? c.getErrorStream() : c.getInputStream();
            String text = read(in);
            JSONObject o;
            try {
                o = text.isEmpty() ? new JSONObject() : new JSONObject(text);
            } catch (Exception e) {
                o = new JSONObject();
            }
            if (code >= 200 && code < 300) return o;
            String err = o.optString("error", "");
            if (err.isEmpty()) err = "The website returned an error (" + code + ").";
            throw new ApiException(err, code);
        } catch (ApiException e) {
            throw e;
        } catch (Exception e) {
            throw new ApiException("Could not reach the parent website. Check the internet connection and try again.", 0);
        } finally {
            if (c != null) c.disconnect();
        }
    }

    static String read(InputStream in) throws Exception {
        if (in == null) return "";
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[4096];
        int n;
        while ((n = in.read(buf)) > 0) {
            out.write(buf, 0, n);
            if (out.size() > 1_000_000) throw new Exception("too large");
        }
        in.close();
        return out.toString("UTF-8");
    }

    public static JSONObject activate(String key, String deviceName) throws ApiException {
        try {
            JSONObject b = new JSONObject();
            b.put("key", key == null ? "" : key.trim());
            b.put("device_name", deviceName);
            b.put("platform", "android");
            b.put("app_version", Store.APP_VERSION);
            JSONObject r = request("POST", "/api/device/activate", b, null);
            if (r.optString("device_token", "").isEmpty()) {
                throw new ApiException("The website did not return a device connection.", 0);
            }
            return r;
        } catch (ApiException e) {
            throw e;
        } catch (Exception e) {
            throw new ApiException("Could not prepare the activation request.", 0);
        }
    }

    public static JSONObject settings(String token, boolean vpnActive) throws ApiException {
        return request("GET", "/api/device/settings?vpn_active=" + (vpnActive ? "1" : "0"), null, token);
    }

    public static JSONObject reportApps(String token, JSONArray apps, JSONObject permissions) throws ApiException {
        try {
            JSONObject b = new JSONObject();
            if (apps != null) b.put("apps", apps);
            if (permissions != null) b.put("permissions", permissions);
            return request("POST", "/api/device/apps", b, token);
        } catch (ApiException e) {
            throw e;
        } catch (Exception e) {
            throw new ApiException("Could not report installed apps.", 0);
        }
    }

    public static JSONObject unblockApp(String token, String pin, String pkg) throws ApiException {
        try {
            JSONObject b = new JSONObject();
            b.put("pin", pin == null ? "" : pin.trim());
            b.put("package", pkg == null ? "" : pkg.trim());
            return request("POST", "/api/device/unblock-app", b, token);
        } catch (ApiException e) {
            throw e;
        } catch (Exception e) {
            throw new ApiException("Could not prepare the unblock request.", 0);
        }
    }
}
