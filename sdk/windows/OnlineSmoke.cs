// Test-only actual .NET -> Go DLL -> CNG -> loopback HTTPS exchange.
// Fixture card and public trust values are not production credentials.
using System;
using System.IO;
using System.Text;
using System.Threading.Tasks;
using System.Security.Cryptography;
using Chezhi.Licensing;

internal static class OnlineSmoke
{
    private static byte[] Hex(string s)
    {
        byte[] b=new byte[s.Length/2];
        for(int i=0;i<b.Length;i++) b[i]=Convert.ToByte(s.Substring(i*2,2),16);
        return b;
    }
    private static void Check(bool x,string label) {if(!x) throw new Exception(label);}
    private static bool Result(Task<bool> t)
    {
        Check(t!=null && t.Wait(30000),"async request timeout or rejected");
        return t.Result;
    }
    private static int Main(string[] args)
    {
        try
        {
            if(args.Length!=4) return 2;
            string[] cfg=File.ReadAllLines(args[0]);
            byte[] hash=Hex(args[2]),scope=Hex(cfg[1]),pub=Hex(cfg[2]),ca=File.ReadAllBytes(args[3]);
            Console.WriteLine("STEP verify DLL");
            byte[] card=Encoding.ASCII.GetBytes("ABCDE-FGHJK-MNPQR-STVWX-YZ012");
            byte[] badHash=(byte[])hash.Clone();badHash[0]^=1;
            bool rejected=false;
            try {new NativeLicenseClient(args[1],badHash,cfg[0],scope,pub,ca);}
            catch(CryptographicException) {rejected=true;}
            Check(rejected,"bad DLL digest accepted");
            NativeLicenseClient client=new NativeLicenseClient(args[1],hash,cfg[0],scope,pub,ca);
            Guid slot=Guid.NewGuid();
            string name="CheZhiTech.License.v1."+slot.ToString("N");
            try
            {
                using(WindowsDeviceKey key=WindowsDeviceKey.Enroll(slot,DeviceKeyPolicy.Software))
                {
                    LicenseMetadata meta;
                    Console.WriteLine("STEP activate with explicit CA");
                    NativeLicenseClient systemRoots=new NativeLicenseClient(args[1],hash,cfg[0],scope,pub);
                    Check(systemRoots.Authorize(LicenseOperation.Activate,card,key,out meta)==LicenseStatus.UntrustedResponse &&
                        meta==null,"untrusted TLS was not reported as a trust failure");
                    NativeLicenseClient invalidCA=new NativeLicenseClient(args[1],hash,cfg[0],scope,pub,new byte[]{1,2,3});
                    Check(invalidCA.Authorize(LicenseOperation.Activate,card,key,out meta)==LicenseStatus.InvalidInput && meta==null,"invalid CA accepted");
                    Check(client.Authorize(LicenseOperation.Activate,card,key,out meta)==LicenseStatus.Ok && meta!=null,"native activation");
                    byte[] fingerprint=key.Fingerprint;
                    using(WindowsDeviceKey reopened=WindowsDeviceKey.Open(slot,DeviceKeyPolicy.Software,fingerprint))
                    using(LicenseCoordinator coordinator=new LicenseCoordinator(client,reopened,card))
                    {
                        Console.WriteLine("STEP validate and renew");
                        Check(Result(coordinator.VerifyAsync(LicenseOperation.Validate)) && coordinator.CanStartProtectedOperation,"native validate");
                        coordinator.NetworkChanged(false);
                        Check(!coordinator.CanStartProtectedOperation && coordinator.VerifyAsync(LicenseOperation.Renew)==null,"offline grant");
                        coordinator.NetworkChanged(true);
                        Check(!coordinator.CanStartProtectedOperation,"network recovery grant");
                        Check(Result(coordinator.VerifyAsync(LicenseOperation.Renew)),"native renew");
                        coordinator.Dispose();
                        Check(!coordinator.CanStartProtectedOperation && coordinator.VerifyAsync(LicenseOperation.Validate)==null,"closed coordinator");
                    }
                    Console.WriteLine("STEP native automatic lease");
                    byte[] request,nonce,grant,id,cardHash;
                    LicenseMetadata lease;
                    Check(client.SupportsAutomaticLease,"lease capability");
                    Check(client.CreateOfflineRequest(key,out request,out nonce)==LicenseStatus.Ok,"signed lease request");
                    Check(client.AuthorizeWithLease(LicenseOperation.Renew,card,key,request,out meta,out grant)==LicenseStatus.Ok&&
                        meta!=null&&grant!=null,"native lease exchange");
                    using(SHA256 sha=SHA256.Create())cardHash=sha.ComputeHash(card);
                    id=new byte[12];Buffer.BlockCopy(cardHash,0,id,0,id.Length);
                    byte[] checkedId;
                    Check(client.CheckOfflineGrantForRevalidation(grant,id,nonce,meta.Revision,key,cardHash,out checkedId,out lease)==LicenseStatus.Ok&&
                        lease!=null&&lease.Revision==meta.Revision&&lease.IssuedAt==meta.IssuedAt&&
                        lease.ExpiresAt-lease.IssuedAt==604800,"verified native lease metadata");
                    byte[] altered=Encoding.ASCII.GetBytes("LEASE-TAMPER-FIXTURE");
                    Check(client.AuthorizeWithLease(LicenseOperation.Validate,altered,key,request,out meta,out grant)==LicenseStatus.UntrustedResponse&&
                        meta==null&&grant==null,"bad lease signature returned partial result");
                    Check(systemRoots.AuthorizeWithLease(LicenseOperation.Validate,card,key,request,out meta,out grant)==LicenseStatus.UntrustedResponse&&
                        meta==null&&grant==null,"lease accepted invalid TLS");
                    Console.WriteLine("PASS native automatic lease dual signatures and fail-closed output");
                    Console.WriteLine("STEP signed decision ABI");
                    NativeLicenseClient.DenialReason reason;
                    ulong denialRevision;
                    Check(client.SupportsSignedDecision,"decision capability");
                    Check(client.AuthorizeDecision(LicenseOperation.Validate,card,key,out meta,out reason,out denialRevision)==LicenseStatus.Ok&&
                        meta!=null&&reason==NativeLicenseClient.DenialReason.Unspecified&&denialRevision==0,"positive decision");
                    byte[] expired=Encoding.ASCII.GetBytes("DECISION-EXPIRED-FIXTURE");
                    Check(client.AuthorizeDecision(LicenseOperation.Validate,expired,key,out meta,out reason,out denialRevision)==LicenseStatus.Denied&&
                        meta==null&&reason==NativeLicenseClient.DenialReason.CardExpired&&denialRevision==7,"verified expiry");
                    byte[] forged=Encoding.ASCII.GetBytes("DECISION-TAMPER-FIXTURE");
                    Check(client.AuthorizeDecision(LicenseOperation.Validate,forged,key,out meta,out reason,out denialRevision)==LicenseStatus.UntrustedResponse&&
                        meta==null&&reason==NativeLicenseClient.DenialReason.Unspecified&&denialRevision==0,"forged denial");
                    byte[] unknown=Encoding.ASCII.GetBytes("DENIED-FIXTURE");
                    Check(client.AuthorizeDecision(LicenseOperation.Validate,unknown,key,out meta,out reason,out denialRevision)==LicenseStatus.Denied&&
                        meta==null&&reason==NativeLicenseClient.DenialReason.Unspecified&&denialRevision==0,"generic denial");
                    Check(systemRoots.AuthorizeDecision(LicenseOperation.Validate,expired,key,out meta,out reason,out denialRevision)==LicenseStatus.UntrustedResponse&&
                        meta==null&&reason==NativeLicenseClient.DenialReason.Unspecified&&denialRevision==0,"untrusted TLS decision");
                    using(WindowsDeviceKey decisionKey=WindowsDeviceKey.Open(slot,DeviceKeyPolicy.Software,fingerprint))
                    using(LicenseCoordinator decisionCoordinator=new LicenseCoordinator(client,decisionKey,expired,true))
                    {
                        Check(!Result(decisionCoordinator.VerifyAsync(LicenseOperation.Validate))&&
                            decisionCoordinator.Phase==AuthorizationPhase.Denied&&
                            decisionCoordinator.DenialReason==AuthorizationDenialReason.CardExpired&&
                            decisionCoordinator.DenialRevision==7&&!decisionCoordinator.CanStartProtectedOperation,
                            "verified denial lost at coordinator");
                        decisionCoordinator.NetworkChanged(false);decisionCoordinator.NetworkChanged(true);
                        Check(decisionCoordinator.DenialReason==AuthorizationDenialReason.CardExpired&&
                            !decisionCoordinator.CanStartProtectedOperation,"network recovery erased signed denial");
                    }
                    Check(client.SupportsLeaseDecision,"signed lease capability");
                    Check(client.CreateOfflineRequest(key,out request,out nonce)==LicenseStatus.Ok,"signed combined request");
                    Check(client.AuthorizeWithLeaseDecision(LicenseOperation.Renew,card,key,request,out meta,out grant,out reason,out denialRevision)==LicenseStatus.Ok&&
                        meta!=null&&grant!=null&&reason==NativeLicenseClient.DenialReason.Unspecified&&denialRevision==0,"combined positive");
                    Check(client.AuthorizeWithLeaseDecision(LicenseOperation.Renew,expired,key,request,out meta,out grant,out reason,out denialRevision)==LicenseStatus.Denied&&
                        meta==null&&grant==null&&reason==NativeLicenseClient.DenialReason.CardExpired&&denialRevision==7,"combined precise expiry");
                    Check(client.AuthorizeWithLeaseDecision(LicenseOperation.Renew,forged,key,request,out meta,out grant,out reason,out denialRevision)==LicenseStatus.UntrustedResponse&&
                        meta==null&&grant==null&&reason==NativeLicenseClient.DenialReason.Unspecified&&denialRevision==0,"combined forged denial");
                    Check(client.AuthorizeWithLeaseDecision(LicenseOperation.Renew,unknown,key,request,out meta,out grant,out reason,out denialRevision)==LicenseStatus.Denied&&
                        meta==null&&grant==null&&reason==NativeLicenseClient.DenialReason.Unspecified&&denialRevision==0,"combined generic denial");
                    Console.WriteLine("PASS signed lease decision ABI positive and negative separation");
                    Console.WriteLine("PASS signed decision positive, precise expiry, generic denial, tampered signature and TLS");
                    Console.WriteLine("STEP reject invalid signing trust, denial and wrong nonce");
                    byte[] wrong=(byte[])pub.Clone();wrong[0]^=1;
                    NativeLicenseClient bad=new NativeLicenseClient(args[1],hash,cfg[0],scope,wrong,ca);
                    Check(bad.Authorize(LicenseOperation.Validate,card,key,out meta)==LicenseStatus.UntrustedResponse && meta==null,"wrong trust key");
                    byte[] denied=Encoding.ASCII.GetBytes("DENIED-FIXTURE");
                    Check(client.Authorize(LicenseOperation.Validate,denied,key,out meta)==LicenseStatus.Denied && meta==null,"denied response");
                    byte[] wrongNonce=Encoding.ASCII.GetBytes("NONCE-FIXTURE");
                    Check(client.Authorize(LicenseOperation.Validate,wrongNonce,key,out meta)==LicenseStatus.UntrustedResponse && meta==null,"signed wrong nonce");
                }
            }
            finally
            {
                CngProvider provider=CngProvider.MicrosoftSoftwareKeyStorageProvider;
                if(CngKey.Exists(name,provider)) using(CngKey key=CngKey.Open(name,provider)) key.Delete();
                Array.Clear(card,0,card.Length);
            }
            Console.WriteLine("PASS Windows native online interop: verified DLL, CNG proof, TLS, activate/validate/renew, denial, wrong trust and wrong nonce, coordinator");
            return 0;
        }
        catch(Exception ex) {Console.Error.WriteLine(ex.GetType().Name+": "+ex.Message);return 1;}
    }
}
