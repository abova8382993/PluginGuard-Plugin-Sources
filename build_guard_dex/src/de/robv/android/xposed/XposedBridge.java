package de.robv.android.xposed;
import java.lang.reflect.Member;
public class XposedBridge {
    public static XC_MethodHook.Unhook hookMethod(Member hookMethod, XC_MethodHook callback) { return null; }
    public static void unhookMethod(Member hookMethod, XC_MethodHook callback) {}
    public static boolean deoptimizeMethod(Member hookMethod) { return false; }
}
