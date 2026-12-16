package ni.dekma.plugin_guard;

public final class VectorScannerBridge {
    private VectorScannerBridge() {}

    public static boolean loadModel(String vecPath) {
        return VectorScannerCore.loadModel(vecPath);
    }

    public static void unloadModel() {
        VectorScannerCore.unloadModel();
    }

    public static boolean isModelLoaded() {
        return VectorScannerCore.isModelLoaded();
    }

    public static int getVectorsCount() {
        return VectorScannerCore.getVectorsCount();
    }

    public static int getMalwareVectorsCount() {
        return VectorScannerCore.getMalwareVectorsCount();
    }

    public static int getModelFormat() {
        return VectorScannerCore.getModelFormat();
    }

    public static float[] evaluateV4Sparse(byte[] wire, int nChunks) {
        return VectorScannerCore.evaluateV4Sparse(wire, nChunks);
    }

    public static float evaluateTop5Mean(float[] vec) {
        return VectorScannerCore.evaluateTop5Mean(vec);
    }

    public static float evaluateMalwareMax(float[] vec) {
        return VectorScannerCore.evaluateMalwareMax(vec);
    }

    public static float evaluateTop5MeanForText(String text) {
        return VectorScannerCore.evaluateTop5MeanForText(text);
    }

    public static float[] evaluateAllChunksForText(String textJoined) {
        return VectorScannerCore.evaluateAllChunksForText(textJoined);
    }

    public static float[] evaluateAllChunksDual(String textJoined) {
        return VectorScannerCore.evaluateAllChunksDual(textJoined);
    }

    public static float calculateEntropy(String text) {
        return VectorScannerCore.calculateEntropy(text);
    }

    public static String scanDexPayload(byte[] dexBytes) {
        return VectorScannerCore.scanDexPayload(dexBytes);
    }

    public static java.util.Map<String, Boolean> installNativeHooks(ClassLoader loader, DexHookBridge.Callback cb) {
        return DexHookBridge.installHooks(loader, cb);
    }

    public static void unhookNativeHooks() {
        DexHookBridge.unhookAll();
    }

    public static java.util.Map<String, Boolean> getNativeHookStatus() {
        return DexHookBridge.getHookStatus();
    }
}
