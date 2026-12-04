// .NET Framework 4.x bridge. Trust values must come from the authenticated
// distribution manifest, never from the API, user input, or a DLL itself.
using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace Chezhi.Licensing
{
    internal sealed class NativeLicenseClient
    {
        private const uint SearchDllLoadDir=0x100, SearchSystem32=0x800;
        private static readonly object LoadGate=new object();
        private static IntPtr module;
        private static string loadedPath;
        private static byte[] loadedHash;
        private static AuthorizeFn invoke;
        private static AuthorizeWithCAFn invokeWithCA;
        private static readonly UTF8Encoding Utf8=new UTF8Encoding(false,true);

        [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
        private static extern IntPtr LoadLibraryEx(string path,IntPtr reserved,uint flags);
        [DllImport("kernel32.dll",CharSet=CharSet.Ansi,ExactSpelling=true,SetLastError=true)]
        private static extern IntPtr GetProcAddress(IntPtr module,string name);
        [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
        private delegate uint VersionFn();
        [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
        private delegate int SignFn(IntPtr context,IntPtr digest,IntPtr signature);
        [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
        private delegate int AuthorizeFn(
            [In] byte[] origin,uint originLen,[In] byte[] deployment,[In] byte[] trusted,
            [In] byte[] card,uint cardLen,[In] byte[] point,SignFn signer,IntPtr context,
            uint op,[In,Out] byte[] output,uint outputLen);

        [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
        private delegate int AuthorizeWithCAFn(
            [In] byte[] origin,uint originLen,[In] byte[] deployment,[In] byte[] trusted,
            [In] byte[] card,uint cardLen,[In] byte[] point,SignFn signer,IntPtr context,
            uint op,[In,Out] byte[] output,uint outputLen,[In] byte[] ca,uint caLen);

        private readonly byte[] origin,scope,publicKey,root;

        private static bool Equal(byte[] a,byte[] b)
        {
            if(a==null||b==null||a.Length!=b.Length) return false;
            int diff=0;for(int i=0;i<a.Length;i++) diff|=a[i]^b[i];
            return diff==0;
        }
        private static Delegate Resolve(string name,Type type)
        {
            IntPtr p=GetProcAddress(module,name);
            if(p==IntPtr.Zero) throw new InvalidOperationException("Missing SDK export.");
            return Marshal.GetDelegateForFunctionPointer(p,type);
        }

        private static void Load(string path,byte[] digest)
        {
            if(IntPtr.Size!=8 || String.IsNullOrEmpty(path) || !Path.IsPathRooted(path) ||
                digest==null || digest.Length!=32) throw new ArgumentException("Invalid native SDK configuration.");
            path=Path.GetFullPath(path);
            lock(LoadGate)
            {
                if(module!=IntPtr.Zero)
                {
                    if(invoke==null || invokeWithCA==null || !String.Equals(path,loadedPath,StringComparison.OrdinalIgnoreCase) ||
                        !Equal(digest,loadedHash)) throw new InvalidOperationException("SDK already loaded or unavailable.");
                    return;
                }
                // Caller must use an ACL-protected, local installation
                // directory. Reject reparse points on this path and hold
                // the file against writes/deletion while hashing/loading.
                for(string p=path;!String.IsNullOrEmpty(p);p=Path.GetDirectoryName(p))
                    if((File.GetAttributes(p)&FileAttributes.ReparsePoint)!=0)
                        throw new IOException("Unexpected SDK reparse point.");
                using(FileStream f=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read))
                using(SHA256 hash=SHA256.Create())
                {
                    if(!Equal(hash.ComputeHash(f),digest)) throw new CryptographicException("SDK integrity mismatch.");
                    // System32 and the trusted DLL directory only. No PATH
                    // or working-directory lookup. Never unload Go runtime.
                    module=LoadLibraryEx(path,IntPtr.Zero,SearchDllLoadDir|SearchSystem32);
                    if(module==IntPtr.Zero) throw new InvalidOperationException("Cannot load native SDK.");
                    loadedPath=path;loadedHash=(byte[])digest.Clone();
                    if(((VersionFn)Resolve("ChezhiLicenseABIVersion",typeof(VersionFn)))()!=1)
                        throw new InvalidOperationException("Unsupported SDK ABI.");
                    invoke=(AuthorizeFn)Resolve("ChezhiLicenseAuthorize",typeof(AuthorizeFn));
                    invokeWithCA=(AuthorizeWithCAFn)Resolve("ChezhiLicenseAuthorizeWithCA",typeof(AuthorizeWithCAFn));
                }
            }
        }

        internal NativeLicenseClient(string dll,byte[] digest,string httpsOrigin,byte[] deployment,byte[] trusted,byte[] explicitCA=null)
        {
            if(String.IsNullOrEmpty(httpsOrigin) || deployment==null || deployment.Length!=32 ||
                trusted==null || trusted.Length!=32) throw new ArgumentException("Invalid SDK trust configuration.");
            origin=Utf8.GetBytes(httpsOrigin);
            if(origin.Length>2048) throw new ArgumentException("Origin too long.");
            scope=(byte[])deployment.Clone();publicKey=(byte[])trusted.Clone();
            if(explicitCA!=null && (explicitCA.Length==0||explicitCA.Length>16384)) throw new ArgumentException("Invalid CA anchor.");
            root=explicitCA==null?null:(byte[])explicitCA.Clone();
            Load(dll,digest);
        }

        internal LicenseStatus Authorize(LicenseOperation operation,byte[] card,WindowsDeviceKey device,out LicenseMetadata metadata)
        {
            metadata=null;
            if(card==null||card.Length==0||card.Length>100||device==null) return LicenseStatus.InvalidInput;
            byte[] output=new byte[32];
            SignFn signer=device.SignCallback;
            try
            {
                int status=root==null?invoke(origin,(uint)origin.Length,scope,publicKey,card,(uint)card.Length,
                    device.PublicPoint,signer,IntPtr.Zero,(uint)operation,output,32):
                    invokeWithCA(origin,(uint)origin.Length,scope,publicKey,card,(uint)card.Length,
                    device.PublicPoint,signer,IntPtr.Zero,(uint)operation,output,32,root,(uint)root.Length);
                if(status!=0)
                {
                    foreach(byte b in output) if(b!=0) return LicenseStatus.UntrustedResponse;
                    return status>=1&&status<=7?(LicenseStatus)status:LicenseStatus.InternalFailure;
                }
                try {metadata=LicenseMetadata.Decode(output);return LicenseStatus.Ok;}
                catch(ArgumentException) {return LicenseStatus.UntrustedResponse;}
            }
            finally
            {
                GC.KeepAlive(signer);GC.KeepAlive(device);
                Array.Clear(output,0,output.Length);
            }
        }

        // Decision ABI is independent of the legacy and lease interfaces.
        internal bool SupportsSignedDecision
        {
            get
            {
                lock(LoadGate)
                {
                    IntPtr v=GetProcAddress(module,"ChezhiLicenseDecisionABIVersion");
                    IntPtr a=GetProcAddress(module,"ChezhiLicenseAuthorizeDecision");
                    if(v==IntPtr.Zero&&a==IntPtr.Zero)return false;
                    if(v==IntPtr.Zero||a==IntPtr.Zero||
                        ((VersionFn)Marshal.GetDelegateForFunctionPointer(v,typeof(VersionFn)))()!=1)
                        throw new InvalidOperationException("Unsupported signed decision SDK ABI.");
                    return true;
                }
            }
        }

        internal enum DenialReason : byte
        {
            Unspecified=0, CardExpired=1, CardRevoked=2, DeviceMismatch=3, DeviceRecoveryRequired=4
        }

        // Explicit opt-in: never silently retry through the legacy endpoint.
        // Negative metadata cannot be used as an authorization receipt.
        internal LicenseStatus AuthorizeDecision(LicenseOperation operation,byte[] card,WindowsDeviceKey device,
            out LicenseMetadata metadata,out DenialReason reason,out ulong denialRevision)
        {
            metadata=null;reason=DenialReason.Unspecified;denialRevision=0;
            if(card==null||card.Length==0||card.Length>100||device==null||!SupportsSignedDecision)
                return LicenseStatus.InvalidInput;
            var output=new byte[41];var data=new byte[32];SignFn signer=device.SignCallback;
            try
            {
                AuthorizeWithCAFn fn;
                lock(LoadGate)fn=(AuthorizeWithCAFn)Resolve("ChezhiLicenseAuthorizeDecision",typeof(AuthorizeWithCAFn));
                int status=fn(origin,(uint)origin.Length,scope,publicKey,card,(uint)card.Length,
                    device.PublicPoint,signer,IntPtr.Zero,(uint)operation,output,(uint)output.Length,
                    root,root==null?0:(uint)root.Length);
                byte code=output[32];
                ulong revision=0;
                for(int i=33;i<41;i++)revision=(revision<<8)|output[i];
                Buffer.BlockCopy(output,0,data,0,32);
                if(status==(int)LicenseStatus.Ok)
                {
                    if(code!=0||revision!=0)return LicenseStatus.UntrustedResponse;
                    try
                    {
                        var m=LicenseMetadata.Decode(data);
                        if(!m.IsValid(DateTimeOffset.UtcNow.ToUnixTimeSeconds()))return LicenseStatus.UntrustedResponse;
                        metadata=m;return LicenseStatus.Ok;
                    }
                    catch(ArgumentException){return LicenseStatus.UntrustedResponse;}
                }
                if(status==(int)LicenseStatus.Denied)
                {
                    if(!Array.TrueForAll(data,b=>b==0)||code>4||
                        (code==0)!=(revision==0)||revision>(ulong)Int64.MaxValue)
                        return LicenseStatus.UntrustedResponse;
                    reason=(DenialReason)code;denialRevision=revision;
                    return LicenseStatus.Denied;
                }
                if(!Array.TrueForAll(output,b=>b==0))return LicenseStatus.UntrustedResponse;
                return status>=1&&status<=7?(LicenseStatus)status:LicenseStatus.InternalFailure;
            }
            finally
            {
                GC.KeepAlive(signer);GC.KeepAlive(device);
                Array.Clear(output,0,output.Length);Array.Clear(data,0,data.Length);
            }
        }

        [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
        private delegate int LeaseAuthorizeFn(
            [In] byte[] origin,uint originLen,[In] byte[] deployment,[In] byte[] trusted,
            [In] byte[] card,uint cardLen,[In] byte[] point,SignFn signer,IntPtr context,uint op,
            [In] byte[] request,uint requestLen,[In,Out] byte[] output,uint outputLen,[In] byte[] ca,uint caLen);

        // Capability is independent of existing ABI 1 and offline ABI 1.
        // A partial or unsupported export is a trust failure, not fallback.
        internal bool SupportsAutomaticLease
        {
            get
            {
                lock(LoadGate)
                {
                    IntPtr v=GetProcAddress(module,"ChezhiLicenseLeaseABIVersion");
                    IntPtr a=GetProcAddress(module,"ChezhiLicenseAuthorizeWithLease");
                    if(v==IntPtr.Zero&&a==IntPtr.Zero)return false;
                    if(v==IntPtr.Zero||a==IntPtr.Zero||
                        ((VersionFn)Marshal.GetDelegateForFunctionPointer(v,typeof(VersionFn)))()!=1)
                        throw new InvalidOperationException("Unsupported automatic lease SDK ABI.");
                    return true;
                }
            }
        }

        // The caller must persist the pending request before this method.
        // A success is evidence, not a durable authorization or permission.
        internal LicenseStatus AuthorizeWithLease(LicenseOperation operation,byte[] card,WindowsDeviceKey device,
            byte[] request,out LicenseMetadata metadata,out byte[] grant)
        {
            metadata=null;grant=null;
            if(card==null||card.Length==0||card.Length>100||device==null||
                request==null||request.Length!=234||!SupportsAutomaticLease)return LicenseStatus.InvalidInput;
            var output=new byte[303];var data=new byte[32];SignFn signer=device.SignCallback;
            try
            {
                LeaseAuthorizeFn fn;
                lock(LoadGate)fn=(LeaseAuthorizeFn)Resolve("ChezhiLicenseAuthorizeWithLease",typeof(LeaseAuthorizeFn));
                int status=fn(origin,(uint)origin.Length,scope,publicKey,card,(uint)card.Length,
                    device.PublicPoint,signer,IntPtr.Zero,(uint)operation,request,(uint)request.Length,
                    output,(uint)output.Length,root,root==null?0:(uint)root.Length);
                if(status!=0)return OfflineFailure(status,output);
                Buffer.BlockCopy(output,0,data,0,data.Length);
                try
                {
                    var m=LicenseMetadata.Decode(data);
                    if(!m.IsValid(DateTimeOffset.UtcNow.ToUnixTimeSeconds()))return LicenseStatus.UntrustedResponse;
                    var wire=new byte[271];Buffer.BlockCopy(output,32,wire,0,wire.Length);
                    if(Array.TrueForAll(wire,b=>b==0))return LicenseStatus.UntrustedResponse;
                    metadata=m;grant=wire;return LicenseStatus.Ok;
                }
                catch(ArgumentException){return LicenseStatus.UntrustedResponse;}
            }
            finally
            {
                GC.KeepAlive(signer);GC.KeepAlive(device);
                Array.Clear(output,0,output.Length);Array.Clear(data,0,data.Length);
            }
        }

        internal bool SupportsLeaseDecision
        {
            get
            {
                lock(LoadGate)
                {
                    IntPtr v=GetProcAddress(module,"ChezhiLicenseLeaseDecisionABIVersion");
                    IntPtr a=GetProcAddress(module,"ChezhiLicenseAuthorizeWithLeaseDecision");
                    if(v==IntPtr.Zero&&a==IntPtr.Zero)return false;
                    if(v==IntPtr.Zero||a==IntPtr.Zero||
                        ((VersionFn)Marshal.GetDelegateForFunctionPointer(v,typeof(VersionFn)))()!=1)
                        throw new InvalidOperationException("Unsupported signed lease decision SDK ABI.");
                    return true;
                }
            }
        }

        internal LicenseStatus AuthorizeWithLeaseDecision(LicenseOperation operation,byte[] card,WindowsDeviceKey device,
            byte[] request,out LicenseMetadata metadata,out byte[] grant,out DenialReason reason,out ulong denialRevision)
        {
            metadata=null;grant=null;reason=DenialReason.Unspecified;denialRevision=0;
            if(card==null||card.Length==0||card.Length>100||device==null||
                request==null||request.Length!=234||!SupportsLeaseDecision)return LicenseStatus.InvalidInput;
            var output=new byte[312];var data=new byte[32];SignFn signer=device.SignCallback;
            try
            {
                LeaseAuthorizeFn fn;
                lock(LoadGate)fn=(LeaseAuthorizeFn)Resolve("ChezhiLicenseAuthorizeWithLeaseDecision",typeof(LeaseAuthorizeFn));
                int status=fn(origin,(uint)origin.Length,scope,publicKey,card,(uint)card.Length,
                    device.PublicPoint,signer,IntPtr.Zero,(uint)operation,request,(uint)request.Length,
                    output,(uint)output.Length,root,root==null?0:(uint)root.Length);
                byte code=output[303];ulong revision=0;
                for(int i=304;i<312;i++)revision=(revision<<8)|output[i];
                if(status==(int)LicenseStatus.Denied)
                {
                    for(int i=0;i<303;i++)if(output[i]!=0)return LicenseStatus.UntrustedResponse;
                    if(code>4||(code==0)!=(revision==0)||revision>(ulong)Int64.MaxValue)
                        return LicenseStatus.UntrustedResponse;
                    reason=(DenialReason)code;denialRevision=revision;return LicenseStatus.Denied;
                }
                if(status!=0)return OfflineFailure(status,output);
                if(code!=0||revision!=0)return LicenseStatus.UntrustedResponse;
                Buffer.BlockCopy(output,0,data,0,data.Length);
                try
                {
                    var m=LicenseMetadata.Decode(data);
                    if(!m.IsValid(DateTimeOffset.UtcNow.ToUnixTimeSeconds()))return LicenseStatus.UntrustedResponse;
                    var wire=new byte[271];Buffer.BlockCopy(output,32,wire,0,wire.Length);
                    if(Array.TrueForAll(wire,b=>b==0))return LicenseStatus.UntrustedResponse;
                    metadata=m;grant=wire;return LicenseStatus.Ok;
                }
                catch(ArgumentException){return LicenseStatus.UntrustedResponse;}
            }
            finally
            {
                GC.KeepAlive(signer);GC.KeepAlive(device);
                Array.Clear(output,0,output.Length);Array.Clear(data,0,data.Length);
            }
        }

        [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
        private delegate int OfflineRequestFn([In] byte[] deployment,[In] byte[] device,
            SignFn signer,IntPtr context,[In,Out] byte[] output,uint outputLen);
        [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
        private delegate int OfflineGrantFn([In] byte[] deployment,[In] byte[] trusted,[In] byte[] raw,uint rawLen,
            [In] byte[] expectedLicense,[In] byte[] nonce,ulong minRevision,[In] byte[] device,
            SignFn signer,IntPtr context,[In,Out] byte[] output,uint outputLen);

        [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
        private delegate int OfflineRevalidationFn([In] byte[] deployment,[In] byte[] trusted,[In] byte[] raw,uint rawLen,
            [In] byte[] expectedLicense,[In] byte[] nonce,ulong minRevision,[In] byte[] device,
            SignFn signer,IntPtr context,[In,Out] byte[] output,uint outputLen,[In] byte[] cardHash);

        // Offline functions are additive. Online-only callers continue to
        // use ABI 1 without requiring the additional exports.
        private static T OfflineExport<T>(string name) where T:class
        {
            lock(LoadGate)
            {
                if(((VersionFn)Resolve("ChezhiLicenseOfflineABIVersion",typeof(VersionFn)))()!=1)
                    throw new InvalidOperationException("Unsupported offline SDK ABI.");
                return (T)(object)Resolve(name,typeof(T));
            }
        }

        internal LicenseStatus CreateOfflineRequest(WindowsDeviceKey device,out byte[] request,out byte[] nonce)
        {
            request=null;nonce=null;
            if(device==null)return LicenseStatus.InvalidInput;
            var output=new byte[266];SignFn signer=device.SignCallback;
            try
            {
                int status=OfflineExport<OfflineRequestFn>("ChezhiLicenseCreateOfflineRequest")(
                    scope,device.PublicPoint,signer,IntPtr.Zero,output,(uint)output.Length);
                if(status!=0)return OfflineFailure(status,output);
                byte[] q=new byte[234],n=new byte[32];
                Buffer.BlockCopy(output,0,n,0,n.Length);Buffer.BlockCopy(output,32,q,0,q.Length);
                if(Array.TrueForAll(n,b=>b==0))return LicenseStatus.UntrustedResponse;
                request=q;nonce=n;return LicenseStatus.Ok;
            }
            finally{GC.KeepAlive(signer);GC.KeepAlive(device);Array.Clear(output,0,output.Length);}
        }

        // Returns signed claims, not admission. The caller must persist a
        // pending nonce, identity, denial/revision and clock checkpoints,
        // and separately enforce its bootstrap/online transition policy.
        internal LicenseStatus CheckOfflineGrant(byte[] raw,byte[] expectedLicense,byte[] nonce,ulong minRevision,
            WindowsDeviceKey device,out byte[] license,out LicenseMetadata metadata)
        {
            return CheckOfflineGrantCore(raw,expectedLicense,nonce,minRevision,device,null,false,out license,out metadata);
        }

        // The digest is the existing V2 card hash, not an online credential.
        // This method only correlates a stored signed grant with a card.
        internal LicenseStatus CheckOfflineGrantForRevalidation(byte[] raw,byte[] expectedLicense,byte[] nonce,ulong minRevision,
            WindowsDeviceKey device,byte[] cardHash,out byte[] license,out LicenseMetadata metadata)
        {
            return CheckOfflineGrantCore(raw,expectedLicense,nonce,minRevision,device,cardHash,true,out license,out metadata);
        }

        private LicenseStatus CheckOfflineGrantCore(byte[] raw,byte[] expectedLicense,byte[] nonce,ulong minRevision,
            WindowsDeviceKey device,byte[] cardHash,bool revalidate,out byte[] license,out LicenseMetadata metadata)
        {
            license=null;metadata=null;
            if(revalidate&&(cardHash==null||cardHash.Length!=32||minRevision==0||Array.TrueForAll(cardHash,b=>b==0)))
                return LicenseStatus.InvalidInput;
            if(raw==null||raw.Length!=271||expectedLicense==null||expectedLicense.Length!=12||
                nonce==null||nonce.Length!=32||device==null||minRevision>(ulong)Int64.MaxValue||
                (Array.TrueForAll(expectedLicense,b=>b==0)!=(minRevision==0)))
                return LicenseStatus.InvalidInput;
            var output=new byte[44];SignFn signer=device.SignCallback;
            try
            {
                int status=revalidate?
                    OfflineExport<OfflineRevalidationFn>("ChezhiLicenseCheckOfflineGrantForRevalidation")(
                        scope,publicKey,raw,(uint)raw.Length,expectedLicense,nonce,minRevision,
                        device.PublicPoint,signer,IntPtr.Zero,output,(uint)output.Length,cardHash):
                    OfflineExport<OfflineGrantFn>("ChezhiLicenseCheckOfflineGrant")(
                        scope,publicKey,raw,(uint)raw.Length,expectedLicense,nonce,minRevision,
                        device.PublicPoint,signer,IntPtr.Zero,output,(uint)output.Length);
                if(status!=0)return OfflineFailure(status,output);
                byte[] id=new byte[12],data=new byte[32];
                Buffer.BlockCopy(output,0,id,0,12);Buffer.BlockCopy(output,12,data,0,32);
                try
                {
                    LicenseMetadata claims=LicenseMetadata.Decode(data);
                    if(Array.TrueForAll(id,b=>b==0)||(!Array.TrueForAll(expectedLicense,b=>b==0)&&!Equal(id,expectedLicense))||
                        claims.Revision==0||claims.Revision<minRevision||claims.Revision>(ulong)Int64.MaxValue||
                        claims.IssuedAt<=0||claims.ExpiresAt<=claims.IssuedAt||claims.ExpiresAt-claims.IssuedAt>604800||
                        (claims.LicenseExpiresAt!=0&&claims.LicenseExpiresAt<claims.ExpiresAt))
                        return LicenseStatus.UntrustedResponse;
                    metadata=claims;license=id;return LicenseStatus.Ok;
                }
                catch(ArgumentException){return LicenseStatus.UntrustedResponse;}
                finally{Array.Clear(data,0,data.Length);}
            }
            finally{GC.KeepAlive(signer);GC.KeepAlive(device);Array.Clear(output,0,output.Length);}
        }

        private static LicenseStatus OfflineFailure(int status,byte[] output)
        {
            foreach(byte b in output)if(b!=0)return LicenseStatus.UntrustedResponse;
            return status>=1&&status<=9?(LicenseStatus)status:LicenseStatus.InternalFailure;
        }
    }
}
