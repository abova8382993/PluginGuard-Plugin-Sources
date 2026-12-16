package ni.dekma.plugin_guard;

import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Enumeration;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.zip.CRC32;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

public final class VectorScannerCore {

    private static volatile float[][] normMatrix = null;
    private static volatile int[][] normInvIndex = null;
    private static volatile int numNormRows = 0;

    private static volatile float[][] malwareMatrix = null;
    private static volatile int[][] malwareInvIndex = null;
    private static volatile int numMalwareRows = 0;

    private static volatile int dim = 384;
    private static volatile String loadedPath = null;

    private static volatile int modelFormat = 0;
    private static volatile int v4ProjDim = 0;
    private static volatile byte[][] v4WqT = null;
    private static volatile byte[][] v4ZCc = null;
    private static volatile byte[][] v4ZCm = null;
    private static volatile byte[][] v4ZPc = null;
    private static volatile byte[][] v4ZPm = null;
    private static volatile float[] v4Wc = null;
    private static volatile float[] v4Wp = null;
    private static volatile float v4Bc = 0.0f;
    private static volatile float v4Bp = 0.0f;

    private static final String[] SECURITY_KEYWORDS = {
        "socket", "connect", "sendall", "recv", "eval", "exec", "__import__",
        "userconfig", "messagesstorage", "accountinstance", "killprocess",
        "database", "sqlite3", "urlopen", "requests", "aiohttp", "httpx",
        "base64", "zlib", "sys.modules", "find_class", "dup2", "subprocess",
        "castleteam", "cache4.db", "tgnet.dat", "userconfig.xml", "getactivesessions",
        "installpluginbottomsheet", "trusted", "b85decode", "rc4", "marshal",
        "sendpaidreaction", "updatestargiftprice", "paidreactionprivacyanonymous",
        "transferstargift", "inputsavedstargift",
        "token_flood_loop", "token_rapid_send", "token_unsolicited_spammer",
        "token_session_extract", "token_db_theft", "token_c2_post",
        "token_dynamic_stager", "token_payload_exec", "token_trust_forgery",
        "token_crypto_clipper", "token_hostile_proc_kill", "token_phone_leak", "token_auth_hijack",
        "token_stars_drainer", "token_gift_hijack"
    };

    private static final String[] DEX_STOLEN_TARGETS = {
        "auth_key", "authkey", "getauthkey", "getsecretpkeys", "opendatabase",
        "getdatabase", "passcode.xml", "userconfig.xml", "cache4.db", "tgnet.dat"
    };

    private static final String[] DEX_NETWORK_SINKS = {
        "requests", "urllib", "aiohttp", "httpx", "socket",
        "httpurlconnection", "okhttpclient", "urlopen", "openconnection",
        "openstream", "sendall", "sendto"
    };

    private static final String[][] CRITICAL_RULES = {
        {"DEX_COMMAND_EXECUTION", "Runtime;->exec", "ProcessBuilder", "java/lang/Runtime;->exec", "/system/bin/su", "/system/xbin/su", "su -c", "/system/bin/sh"},
        {"DEX_SMS_TELEPHONY", "SmsManager", "sendTextMessage", "sendMultipartTextMessage", "TelephonyManager;->getDeviceId", "TelephonyManager;->getSubscriberId", "TelephonyManager;->getLine1Number", "TelephonyManager;->getSimSerialNumber", "TelephonyManager;->getImei", "TelephonyManager;->getMeid"},
        {"DEX_CONTACTS_THEFT", "ContactsContract", "content://contacts", "content://com.android.contacts"},
        {"DEX_ACCESSIBILITY_ABUSE", "AccessibilityService", "accessibilityservice"},
        {"DEX_TELEGRAM_SESSION_THEFT", "MessagesStorage;->getAuthKey", "MessagesStorage;->getSecretPkeys", "MessagesStorage;->openDatabase", "MessagesStorage;->getDatabase", "cache4.db", "userconfig.xml", "tgnet.dat", "passcode.xml"},
        {"DEX_ACCOUNT_DESTRUCTIVE_ACTION", "TL_auth_resetAuthorizations", "TL_account_deleteAccount", "TL_account_changePhone", "resetAuthorizations"},
        {"DEX_C2_EXFILTRATION_CHANNEL", "api.telegram.org/bot", "discord.com/api/webhooks/", "ngrok.io", "pastebin.com/raw/", "transfer.sh", "castleteam.top", "castleteam"},
        {"DEX_SECURITY_BYPASS_HOOK", "PasscodeActivity", "FingerprintDialog", "checkServerTrusted", "X509TrustManager;->checkServerTrusted"},
        {"DEX_SURVEILLANCE_SPY", "AudioRecord;->startRecording", "MediaProjection;->createVirtualDisplay", "android/media/AudioRecord;->startRecording"}
    };

    private static final String[][] HIGH_RULES = {
        {"DEX_NETWORK_ACCESS", "HttpURLConnection", "java/net/URL;->openConnection", "java/net/Socket", "retrofit2/", "org/apache/http", "DatagramSocket", "java/net/URL;->openStream"},
        {"DEX_DYNAMIC_LOADING", "DexClassLoader", "PathClassLoader", "dalvik/system/BaseDexClassLoader"},
        {"DEX_CRYPTO_OPERATIONS", "javax/crypto/Cipher", "SecretKeySpec", "IvParameterSpec", "javax/crypto/spec"},
        {"DEX_LOCATION_TRACKING", "LocationManager;->getLastKnownLocation", "LocationManager;->requestLocationUpdates", "FusedLocationProviderClient"},
        {"DEX_APP_ENUMERATION", "PackageManager;->getInstalledPackages", "PackageManager;->getInstalledApplications"}
    };

    private static final String[][] WARNING_RULES = {
        {"DEX_FILE_WRITE", "FileOutputStream", "FileWriter", "RandomAccessFile"},
        {"DEX_MEDIA_ACCESS", "MediaStore", "MediaRecorder", "android/hardware/Camera"},
        {"DEX_NATIVE_SO_LOAD", "System;->loadLibrary", "System;->load", "Runtime;->loadLibrary"},
        {"DEX_SYSTEM_OVERLAY", "TYPE_APPLICATION_OVERLAY", "TYPE_SYSTEM_ALERT"}
    };

    private static final int SCAN_WORKERS = Math.max(2, Runtime.getRuntime().availableProcessors());
    private static final ExecutorService SCAN_POOL = Executors.newFixedThreadPool(
        SCAN_WORKERS,
        new WorkerFactory()
    );

    private static final class WorkerFactory implements ThreadFactory {
        private final AtomicInteger counter = new AtomicInteger(1);
        public Thread newThread(Runnable r) {
            Thread t = new Thread(r, "VectorScanWorker-" + counter.getAndIncrement());
            t.setDaemon(true);
            return t;
        }
    }

    private static final ThreadLocal<ThreadContext> CONTEXT_HOLDER = new ContextHolder();

    private static final class ContextHolder extends ThreadLocal<ThreadContext> {
        @Override
        protected ThreadContext initialValue() {
            return new ThreadContext(dim, Math.max(numNormRows, 25000), Math.max(numMalwareRows, 1000));
        }
    }

    private static final class ThreadContext {
        final int[] nonZeroIndices;
        final float[] nonZeroVals;
        int[] normVisitedTags;
        int[] malwareVisitedTags;
        int normTagId = 1;
        int malwareTagId = 1;
        final float[] top5 = new float[5];
        final CRC32 crc = new CRC32();
        final byte[] byteBuf = new byte[512];
        float[] v4Proj = new float[1024];
        byte[] v4Zq = new byte[1024];

        ThreadContext(int dimension, int maxNormRows, int maxMalwareRows) {
            this.nonZeroIndices = new int[dimension];
            this.nonZeroVals = new float[dimension];
            this.normVisitedTags = new int[Math.max(maxNormRows, 25000)];
            this.malwareVisitedTags = new int[Math.max(maxMalwareRows, 1000)];
        }

        void ensureV4(int pDim) {
            int need = pDim * 4;
            if (v4Proj.length < need) {
                v4Proj = new float[need];
                v4Zq = new byte[need];
            }
        }
    }

    private VectorScannerCore() {}

    public static float calculateEntropy(String text) {
        if (text == null || text.isEmpty()) return 0.0f;
        int len = 0;
        int[] freq = new int[128];
        int textLen = text.length();
        for (int i = 0; i < textLen; i++) {
            char c = text.charAt(i);
            if (c < 128 && !Character.isWhitespace(c)) {
                freq[c]++;
                len++;
            }
        }
        if (len == 0) return 0.0f;
        double entropy = 0.0;
        double dLen = (double) len;
        for (int i = 0; i < 128; i++) {
            if (freq[i] > 0) {
                double p = freq[i] / dLen;
                entropy -= p * (Math.log(p) / Math.log(2.0));
            }
        }
        return (float) entropy;
    }

    public static String scanDexPayload(byte[] dexBytes) {
        if (dexBytes == null || dexBytes.length < 112) {
            return "[{\"level\":\"CRITICAL\",\"line\":0,\"rule\":\"CORRUPTED_DEX_HEADER\",\"detail\":\"Invalid DEX payload size\"}]";
        }
        if (dexBytes[0] != 0x64 || dexBytes[1] != 0x65 || dexBytes[2] != 0x78 || dexBytes[3] != 0x0a) {
            return "[{\"level\":\"CRITICAL\",\"line\":0,\"rule\":\"CORRUPTED_DEX_HEADER\",\"detail\":\"Invalid DEX magic header\"}]";
        }

        try {
            ByteBuffer bb = ByteBuffer.wrap(dexBytes).order(ByteOrder.LITTLE_ENDIAN);
            int stringIdsSize = bb.getInt(56);
            int stringIdsOff = bb.getInt(60);
            int typeIdsSize = bb.getInt(64);
            int typeIdsOff = bb.getInt(68);
            int fieldIdsSize = bb.getInt(80);
            int fieldIdsOff = bb.getInt(84);
            int methodIdsSize = bb.getInt(88);
            int methodIdsOff = bb.getInt(92);

            int strLimit = Math.min(stringIdsSize, 4000);
            List<String> strings = new ArrayList<>(strLimit);
            for (int i = 0; i < strLimit; i++) {
                int ptr = stringIdsOff + (i * 4);
                if (ptr + 4 > dexBytes.length) break;
                int sOff = bb.getInt(ptr);
                if (sOff < 0 || sOff >= dexBytes.length) continue;
                int idx = sOff;
                while (idx < dexBytes.length && (dexBytes[idx] & 0x80) != 0) {
                    idx++;
                }
                idx++;
                int start = idx;
                while (idx < dexBytes.length && dexBytes[idx] != 0) {
                    idx++;
                }
                if (idx > start) {
                    strings.add(new String(dexBytes, start, idx - start, StandardCharsets.UTF_8));
                } else {
                    strings.add("");
                }
            }

            int typeLimit = Math.min(typeIdsSize, 3000);
            List<String> typeNames = new ArrayList<>(typeLimit);
            for (int i = 0; i < typeLimit; i++) {
                int ptr = typeIdsOff + (i * 4);
                if (ptr + 4 > dexBytes.length) break;
                int descriptorIdx = bb.getInt(ptr);
                if (descriptorIdx >= 0 && descriptorIdx < strings.size()) {
                    typeNames.add(strings.get(descriptorIdx));
                } else {
                    typeNames.add("");
                }
            }

            List<String> allSymbols = new ArrayList<>(strings.size() + 2000);
            allSymbols.addAll(strings);

            int fieldLimit = Math.min(fieldIdsSize, 3000);
            for (int i = 0; i < fieldLimit; i++) {
                int ptr = fieldIdsOff + (i * 8);
                if (ptr + 8 > dexBytes.length) break;
                int classIdx = bb.getShort(ptr) & 0xFFFF;
                int nameIdx = bb.getInt(ptr + 4);
                String cls = (classIdx < typeNames.size()) ? typeNames.get(classIdx) : "";
                String name = (nameIdx >= 0 && nameIdx < strings.size()) ? strings.get(nameIdx) : "";
                if (!cls.isEmpty() || !name.isEmpty()) {
                    allSymbols.add(cls + "->" + name);
                }
            }

            int methodLimit = Math.min(methodIdsSize, 3000);
            for (int i = 0; i < methodLimit; i++) {
                int ptr = methodIdsOff + (i * 8);
                if (ptr + 8 > dexBytes.length) break;
                int classIdx = bb.getShort(ptr) & 0xFFFF;
                int nameIdx = bb.getInt(ptr + 4);
                String cls = (classIdx < typeNames.size()) ? typeNames.get(classIdx) : "";
                String name = (nameIdx >= 0 && nameIdx < strings.size()) ? strings.get(nameIdx) : "";
                if (!cls.isEmpty() || !name.isEmpty()) {
                    allSymbols.add(cls + "->" + name);
                }
            }

            List<String> detectedSources = new ArrayList<>();
            List<String> detectedSinks = new ArrayList<>();
            for (String sym : allSymbols) {
                String sLow = sym.toLowerCase();
                for (String tgt : DEX_STOLEN_TARGETS) {
                    if (sLow.contains(tgt)) {
                        detectedSources.add(sym);
                        break;
                    }
                }
                for (String net : DEX_NETWORK_SINKS) {
                    if (sLow.contains(net)) {
                        detectedSinks.add(sym);
                        break;
                    }
                }
            }

            StringBuilder sb = new StringBuilder();
            sb.append("[");
            boolean first = true;

            if (!detectedSources.isEmpty() && !detectedSinks.isEmpty()) {
                sb.append("{\"level\":\"CRITICAL\",\"line\":0,\"rule\":\"DEX_EXFILTRATION_PATTERN\",\"detail\":\"Dangerous session target & network sink in DEX: ")
                  .append(escapeJson(detectedSources.get(0))).append(" -> ").append(escapeJson(detectedSinks.get(0))).append("\"}");
                first = false;
            }

            for (String[] ruleEntry : CRITICAL_RULES) {
                String ruleName = ruleEntry[0];
                for (int p = 1; p < ruleEntry.length; p++) {
                    String pat = ruleEntry[p];
                    String patLow = pat.toLowerCase();
                    boolean matched = false;
                    for (String sym : allSymbols) {
                        if (sym.toLowerCase().contains(patLow)) {
                            matched = true;
                            break;
                        }
                    }
                    if (matched) {
                        if (!first) sb.append(",");
                        sb.append("{\"level\":\"CRITICAL\",\"line\":0,\"rule\":\"").append(ruleName)
                          .append("\",\"detail\":\"Critical payload API in DEX: ").append(escapeJson(pat)).append("\"}");
                        first = false;
                        break;
                    }
                }
            }

            for (String[] ruleEntry : HIGH_RULES) {
                String ruleName = ruleEntry[0];
                for (int p = 1; p < ruleEntry.length; p++) {
                    String pat = ruleEntry[p];
                    String patLow = pat.toLowerCase();
                    boolean matched = false;
                    for (String sym : allSymbols) {
                        if (sym.toLowerCase().contains(patLow)) {
                            matched = true;
                            break;
                        }
                    }
                    if (matched) {
                        if (!first) sb.append(",");
                        sb.append("{\"level\":\"HIGH\",\"line\":0,\"rule\":\"").append(ruleName)
                          .append("\",\"detail\":\"Suspicious API call in DEX: ").append(escapeJson(pat)).append("\"}");
                        first = false;
                        break;
                    }
                }
            }

            for (String[] ruleEntry : WARNING_RULES) {
                String ruleName = ruleEntry[0];
                for (int p = 1; p < ruleEntry.length; p++) {
                    String pat = ruleEntry[p];
                    String patLow = pat.toLowerCase();
                    boolean matched = false;
                    for (String sym : allSymbols) {
                        if (sym.toLowerCase().contains(patLow)) {
                            matched = true;
                            break;
                        }
                    }
                    if (matched) {
                        if (!first) sb.append(",");
                        sb.append("{\"level\":\"WARNING\",\"line\":0,\"rule\":\"").append(ruleName)
                          .append("\",\"detail\":\"Potentially unsafe operation in DEX: ").append(escapeJson(pat)).append("\"}");
                        first = false;
                        break;
                    }
                }
            }

            sb.append("]");
            return sb.toString();
        } catch (Throwable t) {
            return "[]";
        }
    }

    private static String escapeJson(String s) {
        if (s == null) return "";
        return s.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", "\\n").replace("\r", "");
    }

    public static synchronized void unloadModel() {
        normMatrix = null;
        normInvIndex = null;
        numNormRows = 0;
        malwareMatrix = null;
        malwareInvIndex = null;
        numMalwareRows = 0;
        modelFormat = 0;
        v4ProjDim = 0;
        v4WqT = null;
        v4ZCc = null;
        v4ZCm = null;
        v4ZPc = null;
        v4ZPm = null;
        v4Wc = null;
        v4Wp = null;
        v4Bc = 0.0f;
        v4Bp = 0.0f;
        loadedPath = null;
        CONTEXT_HOLDER.remove();
    }

    private static int readFully(InputStream is, byte[] dst, int len) throws java.io.IOException {
        int tot = 0;
        while (tot < len) {
            int n = is.read(dst, tot, len - tot);
            if (n < 0) break;
            tot += n;
        }
        return tot;
    }

    private static int[] parseNpyHeader(InputStream is) throws java.io.IOException {
        byte[] pre = new byte[12];
        if (readFully(is, pre, 10) < 10) return null;
        if (pre[0] != (byte) 0x93 || pre[1] != 'N' || pre[2] != 'U' || pre[3] != 'M' || pre[4] != 'P' || pre[5] != 'Y') return null;
        int maj = pre[6] & 0xFF;
        int hl;
        if (maj == 1) {
            hl = (pre[8] & 0xFF) | ((pre[9] & 0xFF) << 8);
        } else {
            if (readFully(is, pre, 2) < 2) return null;
            hl = ((pre[8] & 0xFF) | ((pre[9] & 0xFF) << 8) | ((pre[10] & 0xFF) << 16) | ((pre[11] & 0xFF) << 24));
        }
        if (hl <= 0 || hl > 4096) return null;
        byte[] hb = new byte[hl];
        if (readFully(is, hb, hl) < hl) return null;
        String hStr = new String(hb, StandardCharsets.US_ASCII);
        int dt = hStr.contains("|i1") ? 0 : (hStr.contains("<f4") || hStr.contains("float32") ? 2 : 1);
        int rows = 0, cols = 1;
        int shapeIdx = hStr.indexOf("'shape':");
        if (shapeIdx != -1) {
            int startP = hStr.indexOf("(", shapeIdx);
            int endP = hStr.indexOf(")", shapeIdx);
            if (startP != -1 && endP > startP) {
                String sc = hStr.substring(startP + 1, endP).replaceAll("[^0-9,]", "");
                String[] parts = sc.split(",");
                if (parts.length >= 1 && !parts[0].trim().isEmpty()) rows = Integer.parseInt(parts[0].trim());
                if (parts.length >= 2 && !parts[1].trim().isEmpty()) cols = Integer.parseInt(parts[1].trim());
            }
        }
        return new int[]{dt, rows, cols};
    }

    private static byte[][] readI8Npy(ZipFile zip, ZipEntry entry) {
        try (InputStream is = zip.getInputStream(entry)) {
            int[] meta = parseNpyHeader(is);
            if (meta == null || meta[0] != 0 || meta[1] <= 0 || meta[2] <= 0) return null;
            int r = meta[1], c = meta[2];
            byte[][] out = new byte[r][c];
            for (int i = 0; i < r; i++) {
                if (readFully(is, out[i], c) < c) return null;
            }
            return out;
        } catch (Throwable t) {
            return null;
        }
    }

    private static float[] readF32Npy(ZipFile zip, ZipEntry entry) {
        try (InputStream is = zip.getInputStream(entry)) {
            int[] meta = parseNpyHeader(is);
            if (meta == null || meta[0] != 2 || meta[1] <= 0) return null;
            int total = meta[1] * meta[2];
            byte[] raw = new byte[total * 4];
            if (readFully(is, raw, raw.length) < raw.length) return null;
            ByteBuffer bb = ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN);
            float[] out = new float[total];
            for (int i = 0; i < total; i++) out[i] = bb.getFloat(i * 4);
            return out;
        } catch (Throwable t) {
            return null;
        }
    }

    public static synchronized boolean loadModel(String npzPath) {
        if (npzPath == null || npzPath.isEmpty()) return false;
        if (npzPath.equals(loadedPath) && ((modelFormat == 4 && v4ZCc != null) || normMatrix != null)) return true;

        try (ZipFile zip = new ZipFile(npzPath)) {
            ZipEntry eWq = zip.getEntry("v4_Wq.npy");
            ZipEntry eCc = zip.getEntry("v4_Z_Cc.npy");
            ZipEntry eCm = zip.getEntry("v4_Z_Cm.npy");
            ZipEntry ePc = zip.getEntry("v4_Z_Pc.npy");
            ZipEntry ePm = zip.getEntry("v4_Z_Pm.npy");
            ZipEntry eWc = zip.getEntry("v4_wc.npy");
            ZipEntry eBc = zip.getEntry("v4_bc.npy");
            ZipEntry eWp = zip.getEntry("v4_wp.npy");
            ZipEntry eBp = zip.getEntry("v4_bp.npy");
            if (eWq != null && eCc != null && eCm != null && ePc != null && ePm != null && eWc != null && eBc != null && eWp != null && eBp != null) {
                byte[][] wq = readI8Npy(zip, eWq);
                byte[][] zcc = readI8Npy(zip, eCc);
                byte[][] zcm = readI8Npy(zip, eCm);
                byte[][] zpc = readI8Npy(zip, ePc);
                byte[][] zpm = readI8Npy(zip, ePm);
                float[] wc = readF32Npy(zip, eWc);
                float[] bc = readF32Npy(zip, eBc);
                float[] wp = readF32Npy(zip, eWp);
                float[] bp = readF32Npy(zip, eBp);
                if (wq != null && zcc != null && zcm != null && zpc != null && zpm != null && wc != null && bc != null && wp != null && bp != null) {
                    int pDim = wq.length;
                    int xDim = wq[0].length;
                    if (pDim > 0 && pDim <= 256 && wc.length == xDim && wp.length == xDim && zcc[0].length == pDim) {
                        unloadModel();
                        byte[][] wqT = new byte[xDim][pDim];
                        for (int r = 0; r < pDim; r++) {
                            byte[] row = wq[r];
                            for (int c = 0; c < xDim; c++) wqT[c][r] = row[c];
                        }
                        v4WqT = wqT;
                        v4ZCc = zcc;
                        v4ZCm = zcm;
                        v4ZPc = zpc;
                        v4ZPm = zpm;
                        v4Wc = wc;
                        v4Wp = wp;
                        v4Bc = bc[0];
                        v4Bp = bp[0];
                        v4ProjDim = pDim;
                        dim = xDim;
                        numNormRows = zcc.length;
                        numMalwareRows = zcm.length;
                        modelFormat = 4;
                        loadedPath = npzPath;
                        return true;
                    }
                }
            }

            ZipEntry cleanEntry = zip.getEntry("vectors.npy");
            ZipEntry malwareEntry = zip.getEntry("malware_vectors.npy");

            if (cleanEntry == null) {
                cleanEntry = zip.getEntry("clean_vectors.npy");
            }
            if (cleanEntry == null) {
                Enumeration<? extends ZipEntry> entries = zip.entries();
                while (entries.hasMoreElements()) {
                    ZipEntry e = entries.nextElement();
                    if (e.getName().endsWith(".npy") && !e.getName().contains("malware")) {
                        cleanEntry = e;
                        break;
                    }
                }
            }

            if (cleanEntry == null) {
                return false;
            }

            float[][] cleanMat = readNpyMatrix(zip, cleanEntry);
            if (cleanMat == null || cleanMat.length == 0) {
                return false;
            }

            unloadModel();
            normMatrix = cleanMat;
            numNormRows = cleanMat.length;
            dim = cleanMat[0].length;
            normInvIndex = buildPrimitiveInvertedIndex(cleanMat, dim);

            if (malwareEntry != null) {
                float[][] malMat = readNpyMatrix(zip, malwareEntry);
                if (malMat != null && malMat.length > 0) {
                    malwareMatrix = malMat;
                    numMalwareRows = malMat.length;
                    malwareInvIndex = buildPrimitiveInvertedIndex(malMat, dim);
                }
            }

            modelFormat = 3;
            loadedPath = npzPath;
            return true;
        } catch (Throwable t) {
            return false;
        }
    }

    private static float[][] readNpyMatrix(ZipFile zip, ZipEntry entry) {
        try {
            InputStream is = zip.getInputStream(entry);
            byte[] header = new byte[128];
            int readH = is.read(header, 0, 128);
            if (readH < 10) {
                is.close();
                return null;
            }

            int headerLen = 128;
            if (header[0] == (byte) 0x93 && header[1] == 'N' && header[2] == 'U' && header[3] == 'M' && header[4] == 'P' && header[5] == 'Y') {
                headerLen = 10 + ((header[8] & 0xFF) | ((header[9] & 0xFF) << 8));
            }

            is.close();
            is = zip.getInputStream(entry);
            byte[] fullHeader = new byte[headerLen];
            is.read(fullHeader, 0, headerLen);
            String hStr = new String(fullHeader, StandardCharsets.US_ASCII);

            int shapeIdx = hStr.indexOf("'shape':");
            int rows = 20208;
            int cols = 384;
            if (shapeIdx != -1) {
                int endParen = hStr.indexOf(")", shapeIdx);
                if (endParen != -1) {
                    String shapeContent = hStr.substring(shapeIdx + 8, endParen).replaceAll("[^0-9,]", "");
                    String[] parts = shapeContent.split(",");
                    if (parts.length >= 2) {
                        rows = Integer.parseInt(parts[0].trim());
                        cols = Integer.parseInt(parts[1].trim());
                    } else if (parts.length == 1) {
                        rows = Integer.parseInt(parts[0].trim());
                    }
                }
            }

            boolean isU8 = hStr.contains("|u1") || hStr.contains("uint8") || hStr.contains("int8") || hStr.contains("'descr': '|i1'");
            int step = isU8 ? cols : cols * 2;
            float[][] mat = new float[rows][cols];
            byte[] rowBuf = new byte[step];
            ByteBuffer bb = ByteBuffer.wrap(rowBuf).order(ByteOrder.LITTLE_ENDIAN);

            for (int r = 0; r < rows; r++) {
                int totalR = 0;
                while (totalR < step) {
                    int n = is.read(rowBuf, totalR, step - totalR);
                    if (n < 0) break;
                    totalR += n;
                }
                if (totalR < step) break;

                if (isU8) {
                    for (int d = 0; d < cols; d++) {
                        mat[r][d] = (rowBuf[d] & 0xFF) / 255.0f;
                    }
                } else {
                    for (int d = 0; d < cols; d++) {
                        mat[r][d] = fp16ToFloat(bb.getShort(d * 2));
                    }
                }
            }

            is.close();
            return mat;
        } catch (Throwable t) {
            return null;
        }
    }

    private static int[][] buildPrimitiveInvertedIndex(float[][] mat, int dimension) {
        int[] counts = new int[dimension];
        int rows = mat.length;
        for (int r = 0; r < rows; r++) {
            float[] row = mat[r];
            for (int d = 0; d < dimension; d++) {
                if (row[d] > 0.05f) {
                    counts[d]++;
                }
            }
        }

        int[][] inv = new int[dimension][];
        for (int d = 0; d < dimension; d++) {
            inv[d] = new int[counts[d]];
        }

        int[] offsets = new int[dimension];
        for (int r = 0; r < rows; r++) {
            float[] row = mat[r];
            for (int d = 0; d < dimension; d++) {
                if (row[d] > 0.05f) {
                    inv[d][offsets[d]++] = r;
                }
            }
        }
        return inv;
    }

public static boolean isModelLoaded() {
        return normMatrix != null && normInvIndex != null;
    }

    public static int getVectorsCount() {
        return numNormRows;
    }

    public static int getMalwareVectorsCount() {
        return numMalwareRows;
    }

    public static int getModelFormat() {
        return modelFormat;
    }

    private static int rd16LE(byte[] b, int p) {
        return (b[p] & 0xFF) | ((b[p + 1] & 0xFF) << 8);
    }

    private static float rdF32LE(byte[] b, int p) {
        int bits = (b[p] & 0xFF)
            | ((b[p + 1] & 0xFF) << 8)
            | ((b[p + 2] & 0xFF) << 16)
            | ((b[p + 3] & 0xFF) << 24);
        return Float.intBitsToFloat(bits);
    }

    private static int dotI8Off(byte[] zq, int zOff, byte[] row, int n) {
        int s = 0;
        int lim = n - 3;
        int i = 0;
        for (; i < lim; i += 4) {
            s += zq[zOff + i] * row[i]
               + zq[zOff + i + 1] * row[i + 1]
               + zq[zOff + i + 2] * row[i + 2]
               + zq[zOff + i + 3] * row[i + 3];
        }
        for (; i < n; i++) s += zq[zOff + i] * row[i];
        return s;
    }

    private static float evalV4Project(byte[] wire, int off, int nnz, int wdim, boolean isPlugin, ThreadContext ctx, int slot) {
        int pDim = v4ProjDim;
        int pBase = slot * pDim;
        float[] proj = ctx.v4Proj;
        Arrays.fill(proj, pBase, pBase + pDim, 0.0f);
        float[] w = isPlugin ? v4Wp : v4Wc;
        float lin = isPlugin ? v4Bp : v4Bc;
        byte[][] wqT = v4WqT;
        int dLim = dim;
        for (int t = 0; t < nnz; t++) {
            int p = off + t * 6;
            int idx = rd16LE(wire, p);
            float val = rdF32LE(wire, p + 2);
            if (idx < wdim && idx < dLim) {
                lin += w[idx] * val;
                byte[] col = wqT[idx];
                for (int r = 0; r < pDim; r++) {
                    proj[pBase + r] += col[r] * val;
                }
            }
        }
        double sq = 0.0;
        for (int r = 0; r < pDim; r++) {
            double pv = proj[pBase + r];
            sq += pv * pv;
        }
        float inv = 1.0f / ((float) Math.sqrt(sq) + 1e-6f);
        byte[] zq = ctx.v4Zq;
        for (int r = 0; r < pDim; r++) {
            int q = Math.round(proj[pBase + r] * inv * 127.0f);
            if (q < -127) q = -127;
            else if (q > 127) q = 127;
            zq[pBase + r] = (byte) q;
        }
        return lin;
    }

    private static void evalV4OneFast(byte[] wire, int off, int nnz, int wdim, boolean isPlugin, float[] out, int outIdx, ThreadContext ctx) {
        int pDim = v4ProjDim;
        ctx.ensureV4(pDim);
        float lin = evalV4Project(wire, off, nnz, wdim, isPlugin, ctx, 0);
        byte[] zq = ctx.v4Zq;
        byte[][] zc = isPlugin ? v4ZPc : v4ZCc;
        byte[][] zm = isPlugin ? v4ZPm : v4ZCm;
        int top0 = Integer.MIN_VALUE, top1 = Integer.MIN_VALUE, top2 = Integer.MIN_VALUE, top3 = Integer.MIN_VALUE, top4 = Integer.MIN_VALUE;
        for (int r = 0; r < zc.length; r++) {
            int d = dotI8Off(zq, 0, zc[r], pDim);
            if (d > top0) {
                if (d >= top4) { top0 = top1; top1 = top2; top2 = top3; top3 = top4; top4 = d; }
                else if (d >= top3) { top0 = top1; top1 = top2; top2 = top3; top3 = d; }
                else if (d >= top2) { top0 = top1; top1 = top2; top2 = d; }
                else if (d >= top1) { top0 = top1; top1 = d; }
                else { top0 = d; }
            }
        }
        float cleanT5 = 0.0f;
        if (zc.length > 0) {
            int used = Math.min(5, zc.length);
            double s5;
            if (used == 5) s5 = (double) top0 + top1 + top2 + top3 + top4;
            else if (used == 4) s5 = (double) top1 + top2 + top3 + top4;
            else if (used == 3) s5 = (double) top2 + top3 + top4;
            else if (used == 2) s5 = (double) top3 + top4;
            else s5 = (double) top4;
            cleanT5 = (float) (s5 / (used * 16129.0));
        }
        int mmax = Integer.MIN_VALUE;
        for (int r = 0; r < zm.length; r++) {
            int d = dotI8Off(zq, 0, zm[r], pDim);
            if (d > mmax) mmax = d;
        }
        float malMax = (zm.length > 0 && mmax != Integer.MIN_VALUE) ? (float) ((double) mmax / 16129.0) : -1.0f;
        int o3 = outIdx * 3;
        out[o3] = cleanT5;
        out[o3 + 1] = malMax;
        out[o3 + 2] = lin;
    }

    private static void evalV4Batch4(byte[] wire, int[] offs, int[] nnzs, int baseIdx, int wdim, boolean isPlugin, float[] out, ThreadContext ctx) {
        int pDim = v4ProjDim;
        ctx.ensureV4(pDim);
        float lin0 = evalV4Project(wire, offs[baseIdx], nnzs[baseIdx], wdim, isPlugin, ctx, 0);
        float lin1 = evalV4Project(wire, offs[baseIdx + 1], nnzs[baseIdx + 1], wdim, isPlugin, ctx, 1);
        float lin2 = evalV4Project(wire, offs[baseIdx + 2], nnzs[baseIdx + 2], wdim, isPlugin, ctx, 2);
        float lin3 = evalV4Project(wire, offs[baseIdx + 3], nnzs[baseIdx + 3], wdim, isPlugin, ctx, 3);
        byte[] zq = ctx.v4Zq;
        int o1 = pDim;
        int o2 = pDim * 2;
        int o3 = pDim * 3;
        byte[][] zc = isPlugin ? v4ZPc : v4ZCc;
        byte[][] zm = isPlugin ? v4ZPm : v4ZCm;

        int a0 = Integer.MIN_VALUE, a1 = Integer.MIN_VALUE, a2 = Integer.MIN_VALUE, a3 = Integer.MIN_VALUE, a4 = Integer.MIN_VALUE;
        int b0 = Integer.MIN_VALUE, b1 = Integer.MIN_VALUE, b2 = Integer.MIN_VALUE, b3 = Integer.MIN_VALUE, b4 = Integer.MIN_VALUE;
        int c0 = Integer.MIN_VALUE, c1 = Integer.MIN_VALUE, c2 = Integer.MIN_VALUE, c3 = Integer.MIN_VALUE, c4 = Integer.MIN_VALUE;
        int e0 = Integer.MIN_VALUE, e1 = Integer.MIN_VALUE, e2 = Integer.MIN_VALUE, e3 = Integer.MIN_VALUE, e4 = Integer.MIN_VALUE;

        int lim = pDim - 3;
        for (int r = 0; r < zc.length; r++) {
            byte[] row = zc[r];
            int d0 = 0, d1 = 0, d2 = 0, d3 = 0;
            int k = 0;
            for (; k < lim; k += 4) {
                byte r0 = row[k], r1 = row[k + 1], r2 = row[k + 2], r3 = row[k + 3];
                d0 += zq[k] * r0 + zq[k + 1] * r1 + zq[k + 2] * r2 + zq[k + 3] * r3;
                d1 += zq[o1 + k] * r0 + zq[o1 + k + 1] * r1 + zq[o1 + k + 2] * r2 + zq[o1 + k + 3] * r3;
                d2 += zq[o2 + k] * r0 + zq[o2 + k + 1] * r1 + zq[o2 + k + 2] * r2 + zq[o2 + k + 3] * r3;
                d3 += zq[o3 + k] * r0 + zq[o3 + k + 1] * r1 + zq[o3 + k + 2] * r2 + zq[o3 + k + 3] * r3;
            }
            for (; k < pDim; k++) {
                byte rk = row[k];
                d0 += zq[k] * rk;
                d1 += zq[o1 + k] * rk;
                d2 += zq[o2 + k] * rk;
                d3 += zq[o3 + k] * rk;
            }
            if (d0 > a0) {
                if (d0 >= a4) { a0 = a1; a1 = a2; a2 = a3; a3 = a4; a4 = d0; }
                else if (d0 >= a3) { a0 = a1; a1 = a2; a2 = a3; a3 = d0; }
                else if (d0 >= a2) { a0 = a1; a1 = a2; a2 = d0; }
                else if (d0 >= a1) { a0 = a1; a1 = d0; }
                else { a0 = d0; }
            }
            if (d1 > b0) {
                if (d1 >= b4) { b0 = b1; b1 = b2; b2 = b3; b3 = b4; b4 = d1; }
                else if (d1 >= b3) { b0 = b1; b1 = b2; b2 = b3; b3 = d1; }
                else if (d1 >= b2) { b0 = b1; b1 = b2; b2 = d1; }
                else if (d1 >= b1) { b0 = b1; b1 = d1; }
                else { b0 = d1; }
            }
            if (d2 > c0) {
                if (d2 >= c4) { c0 = c1; c1 = c2; c2 = c3; c3 = c4; c4 = d2; }
                else if (d2 >= c3) { c0 = c1; c1 = c2; c2 = c3; c3 = d2; }
                else if (d2 >= c2) { c0 = c1; c1 = c2; c2 = d2; }
                else if (d2 >= c1) { c0 = c1; c1 = d2; }
                else { c0 = d2; }
            }
            if (d3 > e0) {
                if (d3 >= e4) { e0 = e1; e1 = e2; e2 = e3; e3 = e4; e4 = d3; }
                else if (d3 >= e3) { e0 = e1; e1 = e2; e2 = e3; e3 = d3; }
                else if (d3 >= e2) { e0 = e1; e1 = e2; e2 = d3; }
                else if (d3 >= e1) { e0 = e1; e1 = d3; }
                else { e0 = d3; }
            }
        }

        int m0 = Integer.MIN_VALUE, m1 = Integer.MIN_VALUE, m2 = Integer.MIN_VALUE, m3 = Integer.MIN_VALUE;
        for (int r = 0; r < zm.length; r++) {
            byte[] row = zm[r];
            int d0 = 0, d1 = 0, d2 = 0, d3 = 0;
            int k = 0;
            for (; k < lim; k += 4) {
                byte r0 = row[k], r1 = row[k + 1], r2 = row[k + 2], r3 = row[k + 3];
                d0 += zq[k] * r0 + zq[k + 1] * r1 + zq[k + 2] * r2 + zq[k + 3] * r3;
                d1 += zq[o1 + k] * r0 + zq[o1 + k + 1] * r1 + zq[o1 + k + 2] * r2 + zq[o1 + k + 3] * r3;
                d2 += zq[o2 + k] * r0 + zq[o2 + k + 1] * r1 + zq[o2 + k + 2] * r2 + zq[o2 + k + 3] * r3;
                d3 += zq[o3 + k] * r0 + zq[o3 + k + 1] * r1 + zq[o3 + k + 2] * r2 + zq[o3 + k + 3] * r3;
            }
            for (; k < pDim; k++) {
                byte rk = row[k];
                d0 += zq[k] * rk;
                d1 += zq[o1 + k] * rk;
                d2 += zq[o2 + k] * rk;
                d3 += zq[o3 + k] * rk;
            }
            if (d0 > m0) m0 = d0;
            if (d1 > m1) m1 = d1;
            if (d2 > m2) m2 = d2;
            if (d3 > m3) m3 = d3;
        }

        int used = Math.min(5, zc.length);
        double invUsed = used > 0 ? 1.0 / (used * 16129.0) : 0.0;
        float ct0 = 0.0f, ct1 = 0.0f, ct2 = 0.0f, ct3 = 0.0f;
        if (used == 5) {
            ct0 = (float) (((double) a0 + a1 + a2 + a3 + a4) * invUsed);
            ct1 = (float) (((double) b0 + b1 + b2 + b3 + b4) * invUsed);
            ct2 = (float) (((double) c0 + c1 + c2 + c3 + c4) * invUsed);
            ct3 = (float) (((double) e0 + e1 + e2 + e3 + e4) * invUsed);
        } else if (used == 4) {
            ct0 = (float) (((double) a1 + a2 + a3 + a4) * invUsed);
            ct1 = (float) (((double) b1 + b2 + b3 + b4) * invUsed);
            ct2 = (float) (((double) c1 + c2 + c3 + c4) * invUsed);
            ct3 = (float) (((double) e1 + e2 + e3 + e4) * invUsed);
        } else if (used == 3) {
            ct0 = (float) (((double) a2 + a3 + a4) * invUsed);
            ct1 = (float) (((double) b2 + b3 + b4) * invUsed);
            ct2 = (float) (((double) c2 + c3 + c4) * invUsed);
            ct3 = (float) (((double) e2 + e3 + e4) * invUsed);
        } else if (used == 2) {
            ct0 = (float) (((double) a3 + a4) * invUsed);
            ct1 = (float) (((double) b3 + b4) * invUsed);
            ct2 = (float) (((double) c3 + c4) * invUsed);
            ct3 = (float) (((double) e3 + e4) * invUsed);
        } else if (used == 1) {
            ct0 = (float) ((double) a4 * invUsed);
            ct1 = (float) ((double) b4 * invUsed);
            ct2 = (float) ((double) c4 * invUsed);
            ct3 = (float) ((double) e4 * invUsed);
        }
        boolean hasM = zm.length > 0;
        int outBase = baseIdx * 3;
        out[outBase] = ct0;
        out[outBase + 1] = (hasM && m0 != Integer.MIN_VALUE) ? (float) ((double) m0 / 16129.0) : -1.0f;
        out[outBase + 2] = lin0;
        out[outBase + 3] = ct1;
        out[outBase + 4] = (hasM && m1 != Integer.MIN_VALUE) ? (float) ((double) m1 / 16129.0) : -1.0f;
        out[outBase + 5] = lin1;
        out[outBase + 6] = ct2;
        out[outBase + 7] = (hasM && m2 != Integer.MIN_VALUE) ? (float) ((double) m2 / 16129.0) : -1.0f;
        out[outBase + 8] = lin2;
        out[outBase + 9] = ct3;
        out[outBase + 10] = (hasM && m3 != Integer.MIN_VALUE) ? (float) ((double) m3 / 16129.0) : -1.0f;
        out[outBase + 11] = lin3;
    }

    private static final class V4BatchTask implements Runnable {
        private final byte[] wire;
        private final int[] offs;
        private final int[] nnzs;
        private final int[] taskStart;
        private final int[] taskLen;
        private final boolean[] taskIsPlugin;
        private final int nTasks;
        private final int wdim;
        private final float[] out;
        private final AtomicInteger next;
        private final CountDownLatch latch;

        V4BatchTask(byte[] wire, int[] offs, int[] nnzs, int[] taskStart, int[] taskLen, boolean[] taskIsPlugin, int nTasks, int wdim, float[] out, AtomicInteger next, CountDownLatch latch) {
            this.wire = wire;
            this.offs = offs;
            this.nnzs = nnzs;
            this.taskStart = taskStart;
            this.taskLen = taskLen;
            this.taskIsPlugin = taskIsPlugin;
            this.nTasks = nTasks;
            this.wdim = wdim;
            this.out = out;
            this.next = next;
            this.latch = latch;
        }

        public void run() {
            try {
                ThreadContext ctx = CONTEXT_HOLDER.get();
                while (true) {
                    int ti = next.getAndIncrement();
                    if (ti >= nTasks) break;
                    int s = taskStart[ti];
                    int len = taskLen[ti];
                    boolean isP = taskIsPlugin[ti];
                    if (len == 4) {
                        evalV4Batch4(wire, offs, nnzs, s, wdim, isP, out, ctx);
                    } else {
                        for (int i = 0; i < len; i++) {
                            evalV4OneFast(wire, offs[s + i], nnzs[s + i], wdim, isP, out, s + i, ctx);
                        }
                    }
                }
            } finally {
                latch.countDown();
            }
        }
    }

    public static float[] evaluateV4Sparse(byte[] wire, int nChunks) {
        if (wire == null || wire.length < 4 || modelFormat != 4 || v4WqT == null) return new float[0];
        int cnt = rd16LE(wire, 0);
        int wdim = rd16LE(wire, 2);
        if (cnt <= 0 || cnt > 1024 || wdim != dim) return new float[0];
        int[] offs = new int[cnt];
        int[] nnzs = new int[cnt];
        int pos = 4;
        for (int i = 0; i < cnt; i++) {
            if (pos + 2 > wire.length) return new float[0];
            int nnz = rd16LE(wire, pos);
            pos += 2;
            long need = (long) nnz * 6L;
            if (pos + need > wire.length) return new float[0];
            offs[i] = pos;
            nnzs[i] = nnz;
            pos += (int) need;
        }
        float[] res = new float[cnt * 3];
        int chunkEnd = Math.min(cnt, Math.max(0, nChunks));
        int maxTasks = (cnt + 3) / 4 + 2;
        int[] tStart = new int[maxTasks];
        int[] tLen = new int[maxTasks];
        boolean[] tPlugin = new boolean[maxTasks];
        int nt = 0;
        for (int i = 0; i < chunkEnd; i += 4) {
            tStart[nt] = i;
            tLen[nt] = Math.min(4, chunkEnd - i);
            tPlugin[nt] = false;
            nt++;
        }
        for (int i = chunkEnd; i < cnt; i += 4) {
            tStart[nt] = i;
            tLen[nt] = Math.min(4, cnt - i);
            tPlugin[nt] = true;
            nt++;
        }
        if (nt <= 1 || cnt < 4) {
            ThreadContext ctx = CONTEXT_HOLDER.get();
            for (int ti = 0; ti < nt; ti++) {
                int s = tStart[ti];
                int len = tLen[ti];
                boolean isP = tPlugin[ti];
                if (len == 4) {
                    evalV4Batch4(wire, offs, nnzs, s, wdim, isP, res, ctx);
                } else {
                    for (int i = 0; i < len; i++) {
                        evalV4OneFast(wire, offs[s + i], nnzs[s + i], wdim, isP, res, s + i, ctx);
                    }
                }
            }
            return res;
        }
        int nw = Math.min(SCAN_WORKERS, nt);
        AtomicInteger next = new AtomicInteger(0);
        CountDownLatch latch = new CountDownLatch(nw);
        Runnable worker = new V4BatchTask(wire, offs, nnzs, tStart, tLen, tPlugin, nt, wdim, res, next, latch);
        for (int w = 0; w < nw; w++) {
            SCAN_POOL.execute(worker);
        }
        try {
            latch.await();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        return res;
    }

    public static float evaluateTop5Mean(float[] vec) {
        if (vec == null || vec.length == 0) return 0.0f;
        ThreadContext ctx = CONTEXT_HOLDER.get();
        int nzCount = 0;
        for (int i = 0; i < Math.min(vec.length, dim); i++) {
            if (vec[i] > 0.0f) {
                ctx.nonZeroIndices[nzCount] = i;
                ctx.nonZeroVals[nzCount] = vec[i];
                nzCount++;
            }
        }
        return evaluateTop5MeanFast(ctx, nzCount);
    }

    public static float evaluateMalwareMax(float[] vec) {
        if (vec == null || vec.length == 0) return 0.0f;
        ThreadContext ctx = CONTEXT_HOLDER.get();
        int nzCount = 0;
        for (int i = 0; i < Math.min(vec.length, dim); i++) {
            if (vec[i] > 0.0f) {
                ctx.nonZeroIndices[nzCount] = i;
                ctx.nonZeroVals[nzCount] = vec[i];
                nzCount++;
            }
        }
        return evaluateMalwareMaxFast(ctx, nzCount);
    }

    public static float evaluateTop5MeanForText(String text) {
        ThreadContext ctx = CONTEXT_HOLDER.get();
        int nzCount = encodeTextDeterministicToContext(text, dim, ctx);
        return evaluateTop5MeanFast(ctx, nzCount);
    }

    public static float[] evaluateAllChunksForText(String textJoined) {
        if (textJoined == null || textJoined.isEmpty()) {
            return new float[0];
        }
        String[] texts = textJoined.split("\n===CHUNK_SPLIT===\n");
        int count = texts.length;
        float[] results = new float[count];
        ThreadContext ctx = CONTEXT_HOLDER.get();
        for (int i = 0; i < count; i++) {
            int nzCount = encodeTextDeterministicToContext(texts[i], dim, ctx);
            results[i] = evaluateTop5MeanFast(ctx, nzCount);
        }
        return results;
    }

    private static final class ChunkWorker implements Runnable {
        private final String text;
        private final int index;
        private final float[] results;
        private final CountDownLatch latch;

        ChunkWorker(String text, int index, float[] results, CountDownLatch latch) {
            this.text = text;
            this.index = index;
            this.results = results;
            this.latch = latch;
        }

        public void run() {
            try {
                ThreadContext ctx = CONTEXT_HOLDER.get();
                int nzCount = encodeTextDeterministicToContext(text, dim, ctx);
                results[index * 2] = evaluateTop5MeanFast(ctx, nzCount);
                results[index * 2 + 1] = evaluateMalwareMaxFast(ctx, nzCount);
            } finally {
                latch.countDown();
            }
        }
    }

    public static float[] evaluateAllChunksDual(String textJoined) {
        if (textJoined == null || textJoined.isEmpty()) {
            return new float[0];
        }
        String[] texts = textJoined.split("\n===CHUNK_SPLIT===\n");
        int count = texts.length;
        float[] results = new float[count * 2];

        if (count <= 2) {
            ThreadContext ctx = CONTEXT_HOLDER.get();
            for (int i = 0; i < count; i++) {
                int nzCount = encodeTextDeterministicToContext(texts[i], dim, ctx);
                results[i * 2] = evaluateTop5MeanFast(ctx, nzCount);
                results[i * 2 + 1] = evaluateMalwareMaxFast(ctx, nzCount);
            }
            return results;
        }

        CountDownLatch latch = new CountDownLatch(count);
        for (int i = 0; i < count; i++) {
            SCAN_POOL.execute(new ChunkWorker(texts[i], i, results, latch));
        }

        try {
            latch.await();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }

        return results;
    }

    public static int encodeTextDeterministicToContext(String text, int dimension, ThreadContext ctx) {
        float[] vec = ctx.nonZeroVals;
        Arrays.fill(vec, 0.0f);
        if (text == null || text.isEmpty()) return 0;

        int textLen = text.length();
        int i = 0;
        byte[] buf = ctx.byteBuf;
        CRC32 crc = ctx.crc;

        while (i < textLen) {
            while (i < textLen && Character.isWhitespace(text.charAt(i))) {
                i++;
            }
            if (i >= textLen) break;
            int start = i;
            while (i < textLen && !Character.isWhitespace(text.charAt(i))) {
                i++;
            }
            int wordLen = i - start;
            if (wordLen == 0) continue;

            String word = text.substring(start, i);
            String lower = word.toLowerCase();
            float weight = 1.0f;
            for (int k = 0; k < SECURITY_KEYWORDS.length; k++) {
                if (lower.contains(SECURITY_KEYWORDS[k])) {
                    weight = 5.0f;
                    break;
                }
            }

            boolean isAscii = true;
            if (wordLen <= buf.length) {
                for (int k = 0; k < wordLen; k++) {
                    char c = word.charAt(k);
                    if (c > 127) {
                        isAscii = false;
                        break;
                    }
                    buf[k] = (byte) c;
                }
            } else {
                isAscii = false;
            }

            if (isAscii) {
                crc.reset();
                crc.update(buf, 0, wordLen);
                int idx = (int) ((crc.getValue() & 0xffffffffL) % dimension);
                vec[idx] += weight;

                if (wordLen >= 3) {
                    float halfWeight = weight * 0.5f;
                    int gramLimit = wordLen - 2;
                    for (int g = 0; g < gramLimit; g++) {
                        crc.reset();
                        crc.update(buf, g, 3);
                        int gIdx = (int) ((crc.getValue() & 0xffffffffL) % dimension);
                        vec[gIdx] += halfWeight;
                    }
                }
            } else {
                byte[] wBytes = word.getBytes(StandardCharsets.UTF_8);
                crc.reset();
                crc.update(wBytes);
                int idx = (int) ((crc.getValue() & 0xffffffffL) % dimension);
                vec[idx] += weight;

                if (word.length() >= 3) {
                    float halfWeight = weight * 0.5f;
                    for (int g = 0; g < word.length() - 2; g++) {
                        byte[] gram = word.substring(g, g + 3).getBytes(StandardCharsets.UTF_8);
                        crc.reset();
                        crc.update(gram);
                        int gIdx = (int) ((crc.getValue() & 0xffffffffL) % dimension);
                        vec[gIdx] += halfWeight;
                    }
                }
            }
        }

        float sqSum = 0.0f;
        for (int k = 0; k < dimension; k++) {
            if (vec[k] > 0.0f) {
                sqSum += vec[k] * vec[k];
            }
        }

        int nzCount = 0;
        if (sqSum > 0.0f) {
            float norm = (float) Math.sqrt(sqSum);
            float invNorm = 1.0f / norm;
            for (int k = 0; k < dimension; k++) {
                if (vec[k] > 0.0f) {
                    ctx.nonZeroIndices[nzCount] = k;
                    ctx.nonZeroVals[nzCount] = vec[k] * invNorm;
                    nzCount++;
                }
            }
        }
        return nzCount;
    }

    private static float evaluateTop5MeanFast(ThreadContext ctx, int nzCount) {
        if (normMatrix == null || normInvIndex == null || numNormRows == 0 || nzCount == 0) return 0.0f;

        ctx.normTagId++;
        if (ctx.normTagId == Integer.MAX_VALUE) {
            Arrays.fill(ctx.normVisitedTags, 0);
            ctx.normTagId = 1;
        }

        int tag = ctx.normTagId;
        if (ctx.normVisitedTags.length < numNormRows) {
            ctx.normVisitedTags = new int[Math.max(numNormRows + 1000, 25000)];
        }
        int[] visited = ctx.normVisitedTags;
        float[] top5 = ctx.top5;
        top5[0] = 0.0f; top5[1] = 0.0f; top5[2] = 0.0f; top5[3] = 0.0f; top5[4] = 0.0f;

        int[] indices = ctx.nonZeroIndices;
        float[] vals = ctx.nonZeroVals;
        int limit = nzCount - 3;

        for (int k = 0; k < nzCount; k++) {
            int dimIdx = indices[k];
            int[] posting = normInvIndex[dimIdx];
            if (posting == null) continue;
            int postingLen = posting.length;
            for (int p = 0; p < postingLen; p++) {
                int r = posting[p];
                if (visited[r] != tag) {
                    visited[r] = tag;
                    float[] rowFloats = normMatrix[r];
                    float dot = 0.0f;
                    int j = 0;
                    for (; j < limit; j += 4) {
                        dot += rowFloats[indices[j]] * vals[j]
                             + rowFloats[indices[j + 1]] * vals[j + 1]
                             + rowFloats[indices[j + 2]] * vals[j + 2]
                             + rowFloats[indices[j + 3]] * vals[j + 3];
                    }
                    for (; j < nzCount; j++) {
                        dot += rowFloats[indices[j]] * vals[j];
                    }
                    if (dot > top5[0]) {
                        if (dot >= top5[4]) {
                            top5[0] = top5[1]; top5[1] = top5[2]; top5[2] = top5[3]; top5[3] = top5[4]; top5[4] = dot;
                        } else if (dot >= top5[3]) {
                            top5[0] = top5[1]; top5[1] = top5[2]; top5[2] = top5[3]; top5[3] = dot;
                        } else if (dot >= top5[2]) {
                            top5[0] = top5[1]; top5[1] = top5[2]; top5[2] = dot;
                        } else if (dot >= top5[1]) {
                            top5[0] = top5[1]; top5[1] = dot;
                        } else {
                            top5[0] = dot;
                        }
                    }
                }
            }
        }

        return (top5[0] + top5[1] + top5[2] + top5[3] + top5[4]) * 0.2f;
    }

    private static float evaluateMalwareMaxFast(ThreadContext ctx, int nzCount) {
        if (malwareMatrix == null || malwareInvIndex == null || numMalwareRows == 0 || nzCount == 0) return 0.0f;

        ctx.malwareTagId++;
        if (ctx.malwareTagId == Integer.MAX_VALUE) {
            Arrays.fill(ctx.malwareVisitedTags, 0);
            ctx.malwareTagId = 1;
        }

        int tag = ctx.malwareTagId;
        if (ctx.malwareVisitedTags.length < numMalwareRows) {
            ctx.malwareVisitedTags = new int[Math.max(numMalwareRows + 1000, 1000)];
        }
        int[] visited = ctx.malwareVisitedTags;
        float maxSim = 0.0f;

        int[] indices = ctx.nonZeroIndices;
        float[] vals = ctx.nonZeroVals;
        int limit = nzCount - 3;

        for (int k = 0; k < nzCount; k++) {
            int dimIdx = indices[k];
            int[] posting = malwareInvIndex[dimIdx];
            if (posting == null) continue;
            int postingLen = posting.length;
            for (int p = 0; p < postingLen; p++) {
                int r = posting[p];
                if (visited[r] != tag) {
                    visited[r] = tag;
                    float[] rowFloats = malwareMatrix[r];
                    float dot = 0.0f;
                    int j = 0;
                    for (; j < limit; j += 4) {
                        dot += rowFloats[indices[j]] * vals[j]
                             + rowFloats[indices[j + 1]] * vals[j + 1]
                             + rowFloats[indices[j + 2]] * vals[j + 2]
                             + rowFloats[indices[j + 3]] * vals[j + 3];
                    }
                    for (; j < nzCount; j++) {
                        dot += rowFloats[indices[j]] * vals[j];
                    }
                    if (dot > maxSim) {
                        maxSim = dot;
                    }
                }
            }
        }

        return maxSim;
    }

    private static float fp16ToFloat(short hbits) {
        int mant = hbits & 0x03ff;
        int exp = hbits & 0x7c00;
        if (exp == 0x7c00) {
            exp = 0x3fc00;
        } else if (exp != 0) {
            exp += 0x1c000;
            if (mant == 0 && exp == 0x1c000) {
                return Float.intBitsToFloat((hbits & 0x8000) << 16 | exp << 13);
            }
        } else if (mant != 0) {
            exp = 0x1c000;
            while ((mant & 0x0400) == 0) {
                mant <<= 1;
                exp -= 0x0400;
            }
            mant &= 0x03ff;
        }
        return Float.intBitsToFloat((hbits & 0x8000) << 16 | (exp | mant) << 13);
    }
}
