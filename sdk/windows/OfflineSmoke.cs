// Test-only offline DLL -> actual per-user CNG interop, with separate
// process request generation, fixture issuance, and grant import.
using System;
using System.IO;
using System.Security.Cryptography;
using Chezhi.Licensing;

internal static class OfflineSmoke
{
    private static void Require(bool ok,string label){if(!ok)throw new Exception(label);}
    private static byte[] Read(string dir,string name){return File.ReadAllBytes(Path.Combine(dir,name));}
    private static void Write(string dir,string name,byte[] data)
    {
        using(var f=new FileStream(Path.Combine(dir,name),FileMode.CreateNew,FileAccess.Write,FileShare.None))
            f.Write(data,0,data.Length);
    }
    private static byte[] Hash(string path){using(var sha=SHA256.Create())using(var f=File.OpenRead(path))return sha.ComputeHash(f);}
    private static bool Equal(byte[] a,byte[] b)
    {
        if(a==null||b==null||a.Length!=b.Length)return false;
        for(int i=0;i<a.Length;i++)if(a[i]!=b[i])return false;
        return true;
    }
    private static void DeleteFixture(Guid slot,byte[] fingerprint)
    {
        using(WindowsDeviceKey check=WindowsDeviceKey.Open(slot,DeviceKeyPolicy.Software,fingerprint)){}
        using(CngKey key=CngKey.Open("CheZhiTech.License.v1."+slot.ToString("N"),CngProvider.MicrosoftSoftwareKeyStorageProvider))key.Delete();
    }
    private static int Main(string[] args)
    {
        try
        {
            Require(args.Length==3,"arguments");
            string mode=args[0],dir=Path.GetFullPath(args[1]),dll=Path.GetFullPath(args[2]);
            byte[] scope=new byte[32];scope[0]=1;
            if(mode=="request")
            {
                Guid slot=Guid.NewGuid();
                using(WindowsDeviceKey key=WindowsDeviceKey.Enroll(slot,DeviceKeyPolicy.Software))
                {
                    Write(dir,"slot.bin",slot.ToByteArray());
                    Write(dir,"fingerprint.bin",key.Fingerprint);
                    byte[] placeholder=new byte[32];placeholder[0]=1;
                    var client=new NativeLicenseClient(dll,Hash(dll),"https://offline-fixture.invalid",scope,placeholder);
                    byte[] request,nonce;
                    Require(client.CreateOfflineRequest(key,out request,out nonce)==LicenseStatus.Ok,"request");
                    Require(request.Length==234&&nonce.Length==32,"wire length");
                    Write(dir,"request.bin",request);Write(dir,"nonce.bin",nonce);
                }
                Console.WriteLine("OFFLINE_CNG_REQUEST_EXPORTED");
                return 0;
            }
            Guid existing=new Guid(Read(dir,"slot.bin"));
            byte[] fp=Read(dir,"fingerprint.bin");
            if(mode=="cleanup"){DeleteFixture(existing,fp);return 0;}
            Require(mode=="import","mode");
            byte[] raw=Read(dir,"grant.bin"),trust=Read(dir,"trust.bin"),expectedNonce=Read(dir,"nonce.bin");
            var sdk=new NativeLicenseClient(dll,Hash(dll),"https://offline-fixture.invalid",scope,trust);
            using(WindowsDeviceKey key=WindowsDeviceKey.Open(existing,DeviceKeyPolicy.Software,fp))
            {
                byte[] license;LicenseMetadata meta;
                Require(sdk.CheckOfflineGrant(raw,new byte[12],expectedNonce,0,key,out license,out meta)==LicenseStatus.Ok&&
                    meta!=null&&meta.Revision==2&&license.Length==12&&license[0]==1,"first import");
                byte[] saved=(byte[])license.Clone();
                Require(sdk.CheckOfflineGrant(raw,saved,expectedNonce,2,key,out license,out meta)==LicenseStatus.Ok&&Equal(license,saved),"stored identity");
                Require(sdk.CheckOfflineGrant(Read(dir,"expired.bin"),saved,expectedNonce,2,key,out license,out meta)==
                    LicenseStatus.OfflineGrantExpired&&license==null&&meta==null,"expired grant status");
                Require(sdk.CheckOfflineGrant(Read(dir,"future.bin"),saved,expectedNonce,2,key,out license,out meta)==
                    LicenseStatus.OfflineGrantClock&&license==null&&meta==null,"future signed grant status");
                byte[] cardHash=new byte[32];Buffer.BlockCopy(saved,0,cardHash,0,saved.Length);cardHash[31]=1;
                Require(sdk.CheckOfflineGrantForRevalidation(raw,saved,expectedNonce,2,key,cardHash,out license,out meta)==LicenseStatus.Ok&&Equal(license,saved)&&meta.Revision==2,"revalidation identity");
                byte[] wrongCard=(byte[])cardHash.Clone();wrongCard[0]^=1;
                Require(sdk.CheckOfflineGrantForRevalidation(raw,saved,expectedNonce,2,key,wrongCard,out license,out meta)==LicenseStatus.UntrustedResponse&&license==null&&meta==null,"wrong card");
                Require(sdk.CheckOfflineGrantForRevalidation(raw,saved,expectedNonce,2,key,new byte[31],out license,out meta)==LicenseStatus.InvalidInput&&license==null&&meta==null,"short card hash");
                Require(sdk.CheckOfflineGrantForRevalidation(raw,saved,expectedNonce,2,key,new byte[32],out license,out meta)==LicenseStatus.InvalidInput&&license==null&&meta==null,"empty card hash");
                Require(sdk.CheckOfflineGrantForRevalidation(raw,new byte[12],expectedNonce,0,key,cardHash,out license,out meta)==LicenseStatus.InvalidInput&&license==null&&meta==null,"first import not revalidation");
                Require(sdk.CheckOfflineGrantForRevalidation(raw,saved,expectedNonce,3,key,cardHash,out license,out meta)==LicenseStatus.UntrustedResponse&&license==null&&meta==null,"revalidation rollback");
                Require(sdk.CheckOfflineGrant(raw,saved,expectedNonce,3,key,out license,out meta)==LicenseStatus.UntrustedResponse&&license==null&&meta==null,"old revision");
                byte[] wrong=(byte[])expectedNonce.Clone();wrong[0]^=1;
                Require(sdk.CheckOfflineGrant(raw,saved,wrong,2,key,out license,out meta)==LicenseStatus.UntrustedResponse&&license==null&&meta==null,"wrong nonce");
                byte[] changed=(byte[])raw.Clone();changed[changed.Length-1]^=1;
                Require(sdk.CheckOfflineGrant(changed,saved,expectedNonce,2,key,out license,out meta)==LicenseStatus.UntrustedResponse&&license==null&&meta==null,"tampered grant");
                Require(sdk.CheckOfflineGrant(new byte[270],saved,expectedNonce,2,key,out license,out meta)==LicenseStatus.InvalidInput,"truncated grant");
                Require(sdk.CheckOfflineGrant(raw,new byte[12],expectedNonce,2,key,out license,out meta)==LicenseStatus.InvalidInput,"zero identity on reload");
                byte[] badTrust=(byte[])trust.Clone();badTrust[0]^=1;
                var bad=new NativeLicenseClient(dll,Hash(dll),"https://offline-fixture.invalid",scope,badTrust);
                Require(bad.CheckOfflineGrant(raw,saved,expectedNonce,2,key,out license,out meta)==LicenseStatus.UntrustedResponse,"foreign trust");
                Guid other=Guid.NewGuid();byte[] otherFp=null;
                try
                {
                    using(WindowsDeviceKey foreign=WindowsDeviceKey.Enroll(other,DeviceKeyPolicy.Software))
                    {
                        otherFp=foreign.Fingerprint;
                        Require(sdk.CheckOfflineGrant(raw,saved,expectedNonce,2,foreign,out license,out meta)==LicenseStatus.UntrustedResponse,"foreign device");
                    }
                }
                finally{if(otherFp!=null)DeleteFixture(other,otherFp);}
            }
            Console.WriteLine("OFFLINE_CNG_INTEROP_PASS request/sign/import/reopen/tamper/nonce/revision/device/trust");
            return 0;
        }
        catch(Exception e){Console.Error.WriteLine("OfflineSmoke: "+e.GetType().Name+" / "+e.Message);return 1;}
    }
}
