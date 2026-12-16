package ni.dekma.plugin_guard;

import android.os.Handler;
import android.os.Looper;
import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedBridge;

import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ConcurrentHashMap;

final class PluginGuardHookCore {
    private static final List<XC_MethodHook.Unhook> hooks = new ArrayList<XC_MethodHook.Unhook>();
    private static final ConcurrentHashMap<String, Field> fieldCache = new ConcurrentHashMap<String, Field>();
    private static final ConcurrentHashMap<String, Method> methodCache = new ConcurrentHashMap<String, Method>();
    private static final Handler mainHandler = new Handler(Looper.getMainLooper());
    private static ClassLoader customLoader = null;
    private static boolean installed = false;

    private PluginGuardHookCore() {}

    static synchronized void install(ClassLoader cl) {
        if (installed) return;
        installed = true;
        customLoader = cl;
        try {
            hookExteraConfig();
            hookAnalysisSection();
            hookInstallSheet();
        } catch (Throwable ignored) {
        }
    }

    static synchronized void uninstall() {
        if (!installed) return;
        installed = false;
        for (XC_MethodHook.Unhook u : hooks) {
            try {
                if (u != null) u.unhook();
            } catch (Throwable ignored) {
            }
        }
        hooks.clear();
        fieldCache.clear();
        methodCache.clear();
        customLoader = null;
    }

    private static void hookExteraConfig() {
        String[] configClasses = {
            "com.exteragram.messenger.ExteraConfig",
            "com.exteragram.messenger.plugins.ExteraConfig"
        };
        for (String cfgName : configClasses) {
            try {
                Class<?> cfgCls = findClass(cfgName);
                if (cfgCls != null) {
                    for (Method m : cfgCls.getDeclaredMethods()) {
                        if ("getPluginsStaticAnalysis".equals(m.getName())) {
                            m.setAccessible(true);
                            hooks.add(XposedBridge.hookMethod(m, new XC_MethodHook() {
                                @Override
                                protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                                    param.setResult(false);
                                }
                            }));
                        }
                    }
                }
            } catch (Throwable ignored) {
            }
        }
    }

    private static void hookAnalysisSection() {
        String[] classNames = {
            "com.exteragram.messenger.plugins.ui.components.PluginAnalysisSection",
            "com.exteragram.messenger.plugins.p027ui.components.PluginAnalysisSection"
        };
        for (String cName : classNames) {
            try {
                Class<?> secCls = findClass(cName);
                if (secCls == null) continue;
                for (Method m : secCls.getDeclaredMethods()) {
                    String name = m.getName();
                    m.setAccessible(true);
                    if ("isVisible".equals(name)) {
                        hooks.add(XposedBridge.hookMethod(m, new XC_MethodHook() {
                            @Override
                            protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                                param.setResult(false);
                            }
                        }));
                    } else if ("getMaxSeverity".equals(name)) {
                        hooks.add(XposedBridge.hookMethod(m, new XC_MethodHook() {
                            @Override
                            protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                                param.setResult(0);
                            }
                        }));
                    } else if ("fill".equals(name) || "openReport".equals(name) || "setResult".equals(name)) {
                        hooks.add(XposedBridge.hookMethod(m, new XC_MethodHook() {
                            @Override
                            protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                                param.setResult(null);
                            }
                        }));
                    }
                }
            } catch (Throwable ignored) {
            }
        }
    }

    private static void hookInstallSheet() {
        String[] classNames = {
            "com.exteragram.messenger.plugins.ui.components.InstallPluginBottomSheet",
            "com.exteragram.messenger.plugins.p027ui.components.InstallPluginBottomSheet",
            "com.exteragram.messenger.plugins.ui.InstallPluginBottomSheet",
            "com.exteragram.messenger.plugins.ui.PluginInstallBottomSheet"
        };

        for (String cName : classNames) {
            try {
                Class<?> sheetCls = findClass(cName);
                if (sheetCls == null) continue;

                for (Constructor<?> ctor : sheetCls.getDeclaredConstructors()) {
                    ctor.setAccessible(true);
                    hooks.add(XposedBridge.hookMethod(ctor, new XC_MethodHook() {
                        @Override
                        protected void afterHookedMethod(MethodHookParam param) throws Throwable {
                            final Object sheet = param.thisObject;
                            if (sheet != null) {
                                suppressAnalysis(sheet);
                                mainHandler.post(new Runnable() {
                                    @Override
                                    public void run() {
                                        PluginGuardHookBridge.notifySheetCreated(sheet);
                                    }
                                });
                            }
                        }
                    }));
                }

                for (Method m : sheetCls.getDeclaredMethods()) {
                    String name = m.getName();
                    m.setAccessible(true);
                    if ("startAnalysis".equals(name) || "openReport".equals(name)) {
                        hooks.add(XposedBridge.hookMethod(m, new XC_MethodHook() {
                            @Override
                            protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                                param.setResult(null);
                            }
                        }));
                    } else if ("applyButtonState".equals(name)) {
                        hooks.add(XposedBridge.hookMethod(m, new XC_MethodHook() {
                            @Override
                            protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                                Object sheet = param.thisObject;
                                if (sheet != null) {
                                    setField(sheet, "analysisRunning", false);
                                    setField(sheet, "riskAcknowledged", true);
                                    Object sec = getField(sheet, "analysisSection");
                                    if (sec != null) {
                                        invokeMethod(sec, "setDisabled");
                                        setField(sec, "state", 4);
                                    }
                                }
                            }
                            @Override
                            protected void afterHookedMethod(MethodHookParam param) throws Throwable {
                                final Object sheet = param.thisObject;
                                if (sheet != null) {
                                    mainHandler.post(new Runnable() {
                                        @Override
                                        public void run() {
                                            PluginGuardHookBridge.notifySheetCreated(sheet);
                                        }
                                    });
                                }
                            }
                        }));
                    } else if ("fillItems".equals(name)) {
                        hooks.add(XposedBridge.hookMethod(m, new XC_MethodHook() {
                            @Override
                            protected void afterHookedMethod(MethodHookParam param) throws Throwable {
                                if (param.args != null && param.args.length > 0 && param.args[0] instanceof ArrayList) {
                                    ArrayList<?> items = (ArrayList<?>) param.args[0];
                                    for (int i = items.size() - 1; i >= 0; i--) {
                                        Object item = items.get(i);
                                        if (item != null) {
                                            try {
                                                Field f = getFieldFromClass(item.getClass(), "id");
                                                if (f != null && f.getInt(item) == 16800) {
                                                    items.remove(i);
                                                }
                                            } catch (Throwable ignored) {
                                            }
                                        }
                                    }
                                }
                            }
                        }));
                    }
                }

                for (Method m : sheetCls.getMethods()) {
                    if ("show".equals(m.getName()) && m.getParameterTypes().length == 0) {
                        m.setAccessible(true);
                        hooks.add(XposedBridge.hookMethod(m, new XC_MethodHook() {
                            @Override
                            protected void afterHookedMethod(MethodHookParam param) throws Throwable {
                                final Object sheet = param.thisObject;
                                if (sheet != null) {
                                    suppressAnalysis(sheet);
                                    mainHandler.post(new Runnable() {
                                        @Override
                                        public void run() {
                                            PluginGuardHookBridge.notifySheetCreated(sheet);
                                        }
                                    });
                                }
                            }
                        }));
                    }
                }
            } catch (Throwable ignored) {
            }
        }
    }

    private static void suppressAnalysis(Object sheet) {
        if (sheet == null) return;
        try {
            setField(sheet, "analysisRunning", false);
            setField(sheet, "riskAcknowledged", true);

            Object sec = getField(sheet, "analysisSection");
            if (sec != null) {
                invokeMethod(sec, "setDisabled");
                setField(sec, "state", 4);
            }

            Object task = getField(sheet, "analysisTask");
            if (task != null) {
                invokeMethod(task, "cancel");
                setField(sheet, "analysisTask", null);
            }

            invokeMethod(sheet, "applyButtonState", boolean.class, false);

            Object adapter = getField(sheet, "adapter");
            if (adapter != null) {
                invokeMethod(adapter, "update", boolean.class, false);
            }
        } catch (Throwable ignored) {
        }
    }

    private static Class<?> findClass(String name) {
        if (customLoader != null) {
            try {
                return customLoader.loadClass(name);
            } catch (Throwable ignored) {
            }
        }
        try {
            return Class.forName(name);
        } catch (Throwable ignored) {
            try {
                ClassLoader cl = Thread.currentThread().getContextClassLoader();
                if (cl != null) return cl.loadClass(name);
            } catch (Throwable ignored2) {
            }
            try {
                ClassLoader cl2 = PluginGuardHookCore.class.getClassLoader();
                if (cl2 != null) return cl2.loadClass(name);
            } catch (Throwable ignored3) {
            }
            return null;
        }
    }

    private static Field getFieldFromClass(Class<?> cls, String name) {
        String key = cls.getName() + "#" + name;
        Field f = fieldCache.get(key);
        if (f != null) return f;
        Class<?> curr = cls;
        while (curr != null && curr != Object.class) {
            try {
                f = curr.getDeclaredField(name);
                f.setAccessible(true);
                fieldCache.put(key, f);
                return f;
            } catch (NoSuchFieldException e) {
                curr = curr.getSuperclass();
            }
        }
        return null;
    }

    private static Object getField(Object target, String name) {
        if (target == null) return null;
        Field f = getFieldFromClass(target.getClass(), name);
        if (f != null) {
            try {
                return f.get(target);
            } catch (Throwable ignored) {
            }
        }
        return null;
    }

    private static void setField(Object target, String name, Object val) {
        if (target == null) return;
        Field f = getFieldFromClass(target.getClass(), name);
        if (f != null) {
            try {
                f.set(target, val);
            } catch (Throwable ignored) {
            }
        }
    }

    private static Object invokeMethod(Object target, String name) {
        return invokeMethod(target, name, new Class<?>[0], new Object[0]);
    }

    private static Object invokeMethod(Object target, String name, Class<?> pType, Object arg) {
        return invokeMethod(target, name, new Class<?>[]{pType}, new Object[]{arg});
    }

    private static Object invokeMethod(Object target, String name, Class<?>[] pTypes, Object[] args) {
        if (target == null) return null;
        String key = target.getClass().getName() + "#" + name + "(" + pTypes.length + ")";
        Method m = methodCache.get(key);
        if (m == null) {
            Class<?> curr = target.getClass();
            while (curr != null && curr != Object.class) {
                try {
                    m = curr.getDeclaredMethod(name, pTypes);
                    m.setAccessible(true);
                    methodCache.put(key, m);
                    break;
                } catch (NoSuchMethodException e) {
                    curr = curr.getSuperclass();
                }
            }
        }
        if (m != null) {
            try {
                return m.invoke(target, args);
            } catch (Throwable ignored) {
            }
        }
        return null;
    }
}
