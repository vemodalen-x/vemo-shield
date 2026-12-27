-keep public class dev.vemodalen.shielddemo.MainActivity extends android.app.Activity {
    public <init>();
}
-keepclassmembers class * extends android.app.Activity {
    protected void onCreate(android.os.Bundle);
    public void onCreate(android.os.Bundle);
}
-dontwarn java.lang.invoke.**
