package de.robv.android.xposed;
import java.lang.reflect.Member;
public abstract class XC_MethodHook {
    public static class MethodHookParam {
        public Object thisObject;
        public Object[] args;
        public Object method;
        public void setResult(Object result) {}
        public Object getResult() { return null; }
        public Throwable getThrowable() { return null; }
        public void setThrowable(Throwable t) {}
    }
    public static class Unhook {
        public void unhook() {}
        public Member getHookedMethod() { return null; }
        public XC_MethodHook getCallback() { return null; }
    }
    public XC_MethodHook() {}
    public XC_MethodHook(int priority) {}
    protected void beforeHookedMethod(MethodHookParam param) throws Throwable {}
    protected void afterHookedMethod(MethodHookParam param) throws Throwable {}
}
