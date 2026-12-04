// .NET Framework v4 csc-compatible ABI smoke test. No real cards or secrets.
using System;
using System.Runtime.InteropServices;
internal static class AbiSmoke
{
    [DllImport("chezhi_license_sdk.dll", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    internal static extern UInt32 ChezhiLicenseABIVersion();

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate Int32 SignCallback(IntPtr context, IntPtr digest, IntPtr signature);

    [DllImport("chezhi_license_sdk.dll", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    internal static extern Int32 ChezhiLicenseAuthorize(
        IntPtr origin, UInt32 originLen, IntPtr deployment, IntPtr trusted,
        IntPtr card, UInt32 cardLen, IntPtr device, SignCallback signer,
        IntPtr context, UInt32 operation, [In, Out] byte[] output, UInt32 outputLen);


    [DllImport("chezhi_license_sdk.dll", CallingConvention=CallingConvention.Cdecl, ExactSpelling=true)]
    internal static extern UInt32 ChezhiLicenseOfflineABIVersion();

    [DllImport("chezhi_license_sdk.dll", CallingConvention=CallingConvention.Cdecl, ExactSpelling=true)]
    internal static extern Int32 ChezhiLicenseCreateOfflineRequest(IntPtr deployment,IntPtr device,
        SignCallback signer,IntPtr context,[In,Out] byte[] output,UInt32 outputLen);

    [DllImport("chezhi_license_sdk.dll", CallingConvention=CallingConvention.Cdecl, ExactSpelling=true)]
    internal static extern Int32 ChezhiLicenseCheckOfflineGrant(IntPtr deployment,IntPtr trusted,IntPtr raw,
        UInt32 rawLen,IntPtr expectedLicense,IntPtr nonce,UInt64 minRevision,IntPtr device,SignCallback signer,
        IntPtr context,[In,Out] byte[] output,UInt32 outputLen);

    [DllImport("chezhi_license_sdk.dll", CallingConvention=CallingConvention.Cdecl, ExactSpelling=true)]
    internal static extern UInt32 ChezhiLicenseLeaseABIVersion();

    [DllImport("chezhi_license_sdk.dll", CallingConvention=CallingConvention.Cdecl, ExactSpelling=true)]
    internal static extern Int32 ChezhiLicenseAuthorizeWithLease(IntPtr origin,UInt32 originLen,IntPtr deployment,
        IntPtr trusted,IntPtr card,UInt32 cardLen,IntPtr device,SignCallback signer,IntPtr context,UInt32 operation,
        IntPtr request,UInt32 requestLen,[In,Out] byte[] output,UInt32 outputLen,IntPtr ca,UInt32 caLen);

    [DllImport("chezhi_license_sdk.dll", CallingConvention=CallingConvention.Cdecl, ExactSpelling=true)]
    internal static extern UInt32 ChezhiLicenseDecisionABIVersion();

    [DllImport("chezhi_license_sdk.dll", CallingConvention=CallingConvention.Cdecl, ExactSpelling=true)]
    internal static extern Int32 ChezhiLicenseAuthorizeDecision(IntPtr origin,UInt32 originLen,IntPtr deployment,
        IntPtr trusted,IntPtr card,UInt32 cardLen,IntPtr device,SignCallback signer,IntPtr context,UInt32 operation,
        [In,Out] byte[] output,UInt32 outputLen,IntPtr ca,UInt32 caLen);

    [DllImport("chezhi_license_sdk.dll", CallingConvention=CallingConvention.Cdecl, ExactSpelling=true)]
    internal static extern UInt32 ChezhiLicenseLeaseDecisionABIVersion();

    [DllImport("chezhi_license_sdk.dll", CallingConvention=CallingConvention.Cdecl, ExactSpelling=true)]
    internal static extern Int32 ChezhiLicenseAuthorizeWithLeaseDecision(IntPtr origin,UInt32 originLen,IntPtr deployment,
        IntPtr trusted,IntPtr card,UInt32 cardLen,IntPtr device,SignCallback signer,IntPtr context,UInt32 operation,
        IntPtr request,UInt32 requestLen,[In,Out] byte[] output,UInt32 outputLen,IntPtr ca,UInt32 caLen);

    private static bool Cleared(byte[] bytes)
    {
        foreach(byte b in bytes)if(b!=0)return false;
        return true;
    }

    private static int Main()
    {
        if (IntPtr.Size != 8 || ChezhiLicenseABIVersion() != 1) return 1;
        byte[] result = new byte[32];
        for (int i=0;i<result.Length;i++) result[i]=0xA5;
        int status=ChezhiLicenseAuthorize(IntPtr.Zero,0,IntPtr.Zero,IntPtr.Zero,
            IntPtr.Zero,0,IntPtr.Zero,null,IntPtr.Zero,1,result,32);
        if (status != 1) return 2;
        foreach (byte b in result) if (b != 0) return 3;
        if(ChezhiLicenseOfflineABIVersion()!=1)return 4;
        byte[] request=new byte[266],grant=new byte[44];
        for(int i=0;i<request.Length;i++)request[i]=0xA5;
        for(int i=0;i<grant.Length;i++)grant[i]=0xA5;
        if(ChezhiLicenseCreateOfflineRequest(IntPtr.Zero,IntPtr.Zero,null,IntPtr.Zero,request,266)!=1||!Cleared(request))return 5;
        if(ChezhiLicenseCheckOfflineGrant(IntPtr.Zero,IntPtr.Zero,IntPtr.Zero,0,IntPtr.Zero,IntPtr.Zero,0,
            IntPtr.Zero,null,IntPtr.Zero,grant,44)!=1||!Cleared(grant))return 6;
        if(ChezhiLicenseLeaseABIVersion()!=1)return 7;
        byte[] pair=new byte[303];
        for(int i=0;i<pair.Length;i++)pair[i]=0xA5;
        if(ChezhiLicenseAuthorizeWithLease(IntPtr.Zero,0,IntPtr.Zero,IntPtr.Zero,IntPtr.Zero,0,
            IntPtr.Zero,null,IntPtr.Zero,1,IntPtr.Zero,0,pair,303,IntPtr.Zero,0)!=1||!Cleared(pair))return 8;
        if(ChezhiLicenseDecisionABIVersion()!=1)return 9;
        byte[] decision=new byte[41];
        for(int i=0;i<decision.Length;i++)decision[i]=0xA5;
        if(ChezhiLicenseAuthorizeDecision(IntPtr.Zero,0,IntPtr.Zero,IntPtr.Zero,IntPtr.Zero,0,
            IntPtr.Zero,null,IntPtr.Zero,1,decision,41,IntPtr.Zero,0)!=1||!Cleared(decision))return 10;
        if(ChezhiLicenseLeaseDecisionABIVersion()!=1)return 11;
        byte[] combined=new byte[312];
        for(int i=0;i<combined.Length;i++)combined[i]=0xA5;
        if(ChezhiLicenseAuthorizeWithLeaseDecision(IntPtr.Zero,0,IntPtr.Zero,IntPtr.Zero,IntPtr.Zero,0,
            IntPtr.Zero,null,IntPtr.Zero,1,IntPtr.Zero,0,combined,312,IntPtr.Zero,0)!=1||!Cleared(combined))return 12;
        Console.WriteLine("PASS Windows x64 ABI version, invalid input and output clearing (including signed lease decision)");
        return 0;
    }
}
