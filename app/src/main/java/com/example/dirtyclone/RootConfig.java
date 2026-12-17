package com.example.dirtyclone;

public final class RootConfig {
    public static String manager = "KernelSU-Next";
    public static boolean useSetenforce = true;
    public static boolean useMagiskPolicy = true;
    public static boolean useDomainSwitch = true;
    public static boolean useApproach4A = true;
    public static boolean preStageKo = true;
    // New safety/UX toggles
    public static boolean protectPartitions = true;
    public static boolean disableKsuModules = false;
    public static boolean softRebootAfter = false;
    public static boolean launchManagerAfter = true;
    // Compatibility probe state
    public static int compatStatus = 0; // 0=unknown, 1=vulnerable, 2=patched, 3=inconclusive
    private RootConfig() {}
}
