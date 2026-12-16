package ni.dekma.plugin_guard;

import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedBridge;

import java.lang.reflect.AccessibleObject;
import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.lang.reflect.Member;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

public final class DexHookBridge {
    private DexHookBridge() {}

    public interface Callback {
        boolean onShowInstallDialog(Object engine, Object fragment, Object params);
        void onSheetConstructed(Object sheet, Object fragment, Object validationResult, Object params);
        boolean shouldSkipNativeAnalysis(Object sheet);
        boolean onApplyButtonState(Object sheet, boolean animated);
        Boolean onNeedsRiskAck(Object sheet);
        boolean onOpenReport(Object sheet);
        boolean onRequirementAction(Object sheet, Object info);
        boolean onOpenPluginFile(Object sheet, Object file, String name);
        boolean onPluginFileViewerOpen(Object fragment, Object file, String name);
        boolean onPluginFileViewerCanOpen(Object file);
        boolean onFillAnalysisSection(Object section, Object itemsList);
        void onSheetDismissed(Object sheet);
    }

    private static final List<XC_MethodHook.Unhook> activeUnhooks =
            Collections.synchronizedList(new ArrayList<XC_MethodHook.Unhook>());
    private static final Map<String, Boolean> hookStatus =
            new ConcurrentHashMap<String, Boolean>();
    private static volatile Callback activeCallback = null;

    public static void setCallback(Callback cb) {
        activeCallback = cb;
    }

    public static void setCallbackHandler(java.lang.reflect.InvocationHandler handler) {
        if (handler == null) {
            activeCallback = null;
            return;
        }
        try {
            ClassLoader cl = DexHookBridge.class.getClassLoader();
            Class<?> cbCls = Callback.class;
            Object proxy = java.lang.reflect.Proxy.newProxyInstance(cl, new Class<?>[]{cbCls}, handler);
            activeCallback = (Callback) proxy;
        } catch (Throwable ignored) {}
    }

    public static Callback getCallback() {
        return activeCallback;
    }

    public static Map<String, Boolean> getHookStatus() {
        return new HashMap<String, Boolean>(hookStatus);
    }

    public static void unhookAll() {
        synchronized (activeUnhooks) {
            for (XC_MethodHook.Unhook unhook : activeUnhooks) {
                if (unhook != null) {
                    try {
                        unhook.unhook();
                    } catch (Throwable ignored) {}
                }
            }
            activeUnhooks.clear();
        }
        hookStatus.clear();
        activeCallback = null;
    }

    public static boolean deoptimize(Member member) {
        if (member == null) return false;
        try {
            return XposedBridge.deoptimizeMethod(member);
        } catch (Throwable t1) {
            try {
                Class<?> jni = Class.forName("dev.exterahook.runtime.bridge.JniBridgeBindings");
                Method d0 = jni.getDeclaredMethod("deoptimize0", Member.class);
                d0.setAccessible(true);
                Object res = d0.invoke(null, member);
                return Boolean.TRUE.equals(res);
            } catch (Throwable t2) {
                return false;
            }
        }
    }

    public static boolean makeClassInheritable(Class<?> cls) {
        if (cls == null) return false;
        try {
            Class<?> jni = Class.forName("dev.exterahook.runtime.bridge.JniBridgeBindings");
            Method inh = jni.getDeclaredMethod("makeClassInheritable0", Class.class);
            inh.setAccessible(true);
            Object res = inh.invoke(null, cls);
            return Boolean.TRUE.equals(res);
        } catch (Throwable ignored) {
            return false;
        }
    }

    public static XC_MethodHook.Unhook hookMember(Member member, XC_MethodHook hook) {
        if (member == null || hook == null) return null;
        try {
            if (member instanceof AccessibleObject) {
                ((AccessibleObject) member).setAccessible(true);
            }
            makeClassInheritable(member.getDeclaringClass());
            deoptimize(member);
            XC_MethodHook.Unhook unhook = XposedBridge.hookMethod(member, hook);
            if (unhook != null) {
                activeUnhooks.add(unhook);
            }
            return unhook;
        } catch (Throwable t) {
            return null;
        }
    }

    public static Class<?> findClass(ClassLoader loader, String... names) {
        for (String name : names) {
            if (name == null || name.isEmpty()) continue;
            if (loader != null) {
                try {
                    return loader.loadClass(name);
                } catch (Throwable ignored) {}
            }
            try {
                return Class.forName(name);
            } catch (Throwable ignored) {}
            try {
                ClassLoader tcl = Thread.currentThread().getContextClassLoader();
                if (tcl != null && tcl != loader) {
                    return tcl.loadClass(name);
                }
            } catch (Throwable ignored) {}
        }
        return null;
    }

    public static Object getField(Object target, String fieldName) {
        if (target == null || fieldName == null) return null;
        Class<?> curr = target instanceof Class ? (Class<?>) target : target.getClass();
        while (curr != null && curr != Object.class) {
            try {
                Field f = curr.getDeclaredField(fieldName);
                f.setAccessible(true);
                return f.get(target instanceof Class ? null : target);
            } catch (Throwable ignored) {
                curr = curr.getSuperclass();
            }
        }
        return null;
    }

    public static boolean setField(Object target, String fieldName, Object value) {
        if (target == null || fieldName == null) return false;
        Class<?> curr = target instanceof Class ? (Class<?>) target : target.getClass();
        while (curr != null && curr != Object.class) {
            try {
                Field f = curr.getDeclaredField(fieldName);
                f.setAccessible(true);
                f.set(target instanceof Class ? null : target, value);
                return true;
            } catch (Throwable ignored) {
                curr = curr.getSuperclass();
            }
        }
        return false;
    }

    public static Map<String, Boolean> installHooks(ClassLoader loader, Callback callback) {
        if (callback != null) {
            setCallback(callback);
        }

        // 1. PythonPluginsEngine.showInstallDialog
        Class<?> engineCls = findClass(loader,
                "com.exteragram.messenger.plugins.PythonPluginsEngine",
                "app.exteraless.plugins.PythonPluginsEngine");
        if (engineCls != null) {
            boolean engineHooked = false;
            for (Method m : engineCls.getDeclaredMethods()) {
                if ("showInstallDialog".equals(m.getName())) {
                    XC_MethodHook.Unhook unhook = hookMember(m, new XC_MethodHook() {
                        @Override
                        protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                            Callback cb = activeCallback;
                            if (cb != null) {
                                Object fragment = param.args != null && param.args.length > 0 ? param.args[0] : null;
                                Object params = param.args != null && param.args.length > 1 ? param.args[1] : null;
                                if (cb.onShowInstallDialog(param.thisObject, fragment, params)) {
                                    param.setResult(null);
                                }
                            }
                        }
                    });
                    if (unhook != null) engineHooked = true;
                }
            }
            hookStatus.put("engine.showInstallDialog", engineHooked);
        } else {
            hookStatus.put("engine.showInstallDialog", false);
        }

        // 2. InstallPluginBottomSheet
        Class<?> sheetCls = findClass(loader,
                "com.exteragram.messenger.plugins.ui.components.InstallPluginBottomSheet",
                "app.exteraless.plugins.ui.components.InstallPluginBottomSheet");
        if (sheetCls != null) {
            makeClassInheritable(sheetCls);

            // Constructors
            boolean ctorHooked = false;
            for (Constructor<?> c : sheetCls.getDeclaredConstructors()) {
                XC_MethodHook.Unhook unhook = hookMember(c, new XC_MethodHook() {
                    @Override
                    protected void afterHookedMethod(MethodHookParam param) throws Throwable {
                        Callback cb = activeCallback;
                        if (cb != null) {
                            Object fragment = param.args != null && param.args.length > 0 ? param.args[0] : null;
                            Object validation = param.args != null && param.args.length > 1 ? param.args[1] : null;
                            Object params = param.args != null && param.args.length > 2 ? param.args[2] : null;
                            cb.onSheetConstructed(param.thisObject, fragment, validation, params);
                        }
                    }
                });
                if (unhook != null) ctorHooked = true;
            }
            hookStatus.put("sheet.constructor", ctorHooked);

            // Methods on InstallPluginBottomSheet
            for (Method m : sheetCls.getDeclaredMethods()) {
                String name = m.getName();
                if ("startAnalysis".equals(name)) {
                    XC_MethodHook.Unhook unhook = hookMember(m, new XC_MethodHook() {
                        @Override
                        protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                            Callback cb = activeCallback;
                            if (cb != null && cb.shouldSkipNativeAnalysis(param.thisObject)) {
                                param.setResult(null);
                            }
                        }
                    });
                    hookStatus.put("sheet.startAnalysis", unhook != null);
                } else if ("applyButtonState".equals(name)) {
                    XC_MethodHook.Unhook unhook = hookMember(m, new XC_MethodHook() {
                        @Override
                        protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                            Callback cb = activeCallback;
                            if (cb != null) {
                                boolean anim = param.args != null && param.args.length > 0 && Boolean.TRUE.equals(param.args[0]);
                                if (cb.onApplyButtonState(param.thisObject, anim)) {
                                    param.setResult(null);
                                }
                            }
                        }
                    });
                    hookStatus.put("sheet.applyButtonState", unhook != null);
                } else if ("needsRiskAcknowledgement".equals(name)) {
                    XC_MethodHook.Unhook unhook = hookMember(m, new XC_MethodHook() {
                        @Override
                        protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                            Callback cb = activeCallback;
                            if (cb != null) {
                                Boolean res = cb.onNeedsRiskAck(param.thisObject);
                                if (res != null) {
                                    param.setResult(res);
                                }
                            }
                        }
                    });
                    hookStatus.put("sheet.needsRiskAcknowledgement", unhook != null);
                } else if ("openReport".equals(name)) {
                    XC_MethodHook.Unhook unhook = hookMember(m, new XC_MethodHook() {
                        @Override
                        protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                            Callback cb = activeCallback;
                            if (cb != null && cb.onOpenReport(param.thisObject)) {
                                param.setResult(null);
                            }
                        }
                    });
                    hookStatus.put("sheet.openReport", unhook != null);
                } else if ("onRequirementAction".equals(name)) {
                    XC_MethodHook.Unhook unhook = hookMember(m, new XC_MethodHook() {
                        @Override
                        protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                            Callback cb = activeCallback;
                            if (cb != null && param.args != null && param.args.length > 0) {
                                if (cb.onRequirementAction(param.thisObject, param.args[0])) {
                                    param.setResult(null);
                                }
                            }
                        }
                    });
                    hookStatus.put("sheet.onRequirementAction", unhook != null);
                } else if ("openPluginFile".equals(name)) {
                    XC_MethodHook.Unhook unhook = hookMember(m, new XC_MethodHook() {
                        @Override
                        protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                            Callback cb = activeCallback;
                            if (cb != null) {
                                Object fileArg = (param.args != null && param.args.length > 0) ? param.args[0] : null;
                                String fname = (param.args != null && param.args.length > 1 && param.args[1] != null) ? param.args[1].toString() : null;
                                if (cb.onOpenPluginFile(param.thisObject, fileArg, fname)) {
                                    param.setResult(null);
                                }
                            }
                        }
                    });
                    hookStatus.put("sheet.openPluginFile", unhook != null);
                } else if ("dismiss".equals(name)) {
                    XC_MethodHook.Unhook unhook = hookMember(m, new XC_MethodHook() {
                        @Override
                        protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                            Callback cb = activeCallback;
                            if (cb != null) {
                                cb.onSheetDismissed(param.thisObject);
                            }
                        }
                    });
                    hookStatus.put("sheet.dismiss", unhook != null);
                }
            }

            // Also check inherited dismiss if not declared
            if (!hookStatus.containsKey("sheet.dismiss")) {
                try {
                    Method dm = sheetCls.getMethod("dismiss");
                    XC_MethodHook.Unhook unhook = hookMember(dm, new XC_MethodHook() {
                        @Override
                        protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                            Callback cb = activeCallback;
                            if (cb != null) {
                                cb.onSheetDismissed(param.thisObject);
                            }
                        }
                    });
                    hookStatus.put("sheet.dismiss", unhook != null);
                } catch (Throwable ignored) {}
            }
        }

        // 3. PluginAnalysisSection.fill
        Class<?> secCls = findClass(loader,
                "com.exteragram.messenger.plugins.ui.components.PluginAnalysisSection",
                "app.exteraless.plugins.ui.components.PluginAnalysisSection");
        if (secCls != null) {
            makeClassInheritable(secCls);
            boolean fillHooked = false;
            for (Method m : secCls.getDeclaredMethods()) {
                if ("fill".equals(m.getName())) {
                    XC_MethodHook.Unhook unhook = hookMember(m, new XC_MethodHook() {
                        @Override
                        protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                            Callback cb = activeCallback;
                            if (cb != null && param.args != null && param.args.length > 0) {
                                if (cb.onFillAnalysisSection(param.thisObject, param.args[0])) {
                                    param.setResult(null);
                                }
                            }
                        }
                    });
                    if (unhook != null) fillHooked = true;
                }
            }
            hookStatus.put("section.fill", fillHooked);
        } else {
            hookStatus.put("section.fill", false);
        }

        // 4. PluginFileViewer hooks (open, openExternally, canOpen)
        Class<?> viewerCls = findClass(loader,
                "com.exteragram.messenger.plugins.ui.components.PluginFileViewer",
                "app.exteraless.plugins.ui.components.PluginFileViewer");
        if (viewerCls != null) {
            boolean viewerOpenHooked = false;
            for (Method m : viewerCls.getDeclaredMethods()) {
                String mName = m.getName();
                if ("open".equals(mName)) {
                    XC_MethodHook.Unhook unhook = hookMember(m, new XC_MethodHook() {
                        @Override
                        protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                            Callback cb = activeCallback;
                            if (cb != null && param.args != null && param.args.length >= 2) {
                                String fname = (param.args.length > 2 && param.args[2] != null) ? param.args[2].toString() : null;
                                if (cb.onPluginFileViewerOpen(param.args[0], param.args[1], fname)) {
                                    param.setResult(Boolean.TRUE);
                                }
                            }
                        }
                    });
                    if (unhook != null) viewerOpenHooked = true;
                } else if ("openExternally".equals(mName)) {
                    XC_MethodHook.Unhook unhook = hookMember(m, new XC_MethodHook() {
                        @Override
                        protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                            Callback cb = activeCallback;
                            if (cb != null && param.args != null && param.args.length >= 2) {
                                String fname = (param.args.length > 2 && param.args[2] != null) ? param.args[2].toString() : null;
                                if (cb.onPluginFileViewerOpen(param.args[0], param.args[1], fname)) {
                                    param.setResult(Boolean.TRUE);
                                }
                            }
                        }
                    });
                    if (unhook != null) hookStatus.put("viewer.openExternally", true);
                } else if ("canOpen".equals(mName)) {
                    XC_MethodHook.Unhook unhook = hookMember(m, new XC_MethodHook() {
                        @Override
                        protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                            Callback cb = activeCallback;
                            if (cb != null && param.args != null && param.args.length > 0 && param.args[0] != null) {
                                if (cb.onPluginFileViewerCanOpen(param.args[0])) {
                                    param.setResult(Boolean.TRUE);
                                }
                            }
                        }
                    });
                    if (unhook != null) hookStatus.put("viewer.canOpen", true);
                }
            }
            hookStatus.put("viewer.open", viewerOpenHooked);
        } else {
            hookStatus.put("viewer.open", false);
        }

        // 5. Fallback: hook org.telegram.ui.ActionBar.BottomSheet.show
        Class<?> bsCls = findClass(loader, "org.telegram.ui.ActionBar.BottomSheet");
        if (bsCls != null) {
            boolean bsHooked = false;
            for (Method m : bsCls.getDeclaredMethods()) {
                if ("show".equals(m.getName()) && m.getParameterTypes().length == 0) {
                    XC_MethodHook.Unhook unhook = hookMember(m, new XC_MethodHook() {
                        @Override
                        protected void afterHookedMethod(MethodHookParam param) throws Throwable {
                            if (param.thisObject != null) {
                                String cn = param.thisObject.getClass().getName();
                                if (cn.contains("InstallPluginBottomSheet")) {
                                    Callback cb = activeCallback;
                                    if (cb != null) {
                                        cb.onSheetConstructed(param.thisObject, null, null, null);
                                    }
                                }
                            }
                        }
                    });
                    if (unhook != null) bsHooked = true;
                }
            }
            hookStatus.put("bottomsheet.show", bsHooked);
        }

        return getHookStatus();
    }
}
