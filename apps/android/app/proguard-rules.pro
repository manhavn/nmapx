-keep class com.manhavn.nmapx.NativeScanner {
    *;
}
-keepclasseswithmembernames,includedescriptorclasses class * {
    native <methods>;
}
