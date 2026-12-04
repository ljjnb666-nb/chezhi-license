// One fixed card/device/trust context. Native work stays off the UI thread.
// Logical cancellation invalidates late completion, never releases a live
// CNG handle or allows a second concurrent native call.
using System;
using System.Threading;
using System.Threading.Tasks;

namespace Chezhi.Licensing
{
    internal sealed class LicenseCoordinator : IDisposable
    {
        private readonly object gate=new object();
        private readonly NativeLicenseClient client;
        private readonly AuthorizationState state=new AuthorizationState();
        private WindowsDeviceKey device;
        private byte[] card;
        private bool closing;
        private readonly bool signedDecision;
        private Task<bool> pending;

        // Ownership of device transfers only on successful construction.
        internal LicenseCoordinator(NativeLicenseClient sdk,WindowsDeviceKey key,byte[] cardBytes,bool useSignedDecision=false)
        {
            if(sdk==null||key==null||cardBytes==null||cardBytes.Length==0||cardBytes.Length>100)
                throw new ArgumentException("Invalid authorization context.");
            if(useSignedDecision&&!sdk.SupportsSignedDecision)throw new InvalidOperationException("Signed decision capability required.");
            client=sdk;device=key;card=(byte[])cardBytes.Clone();signedDecision=useSignedDecision;
        }

        internal AuthorizationPhase Phase {get{return state.Phase;}}
        internal bool CanStartProtectedOperation {get{return state.CanStartProtectedOperation;}}
        internal bool Busy {get{return state.Busy;}}
        internal AuthorizationDenialReason DenialReason {get{return state.DenialReason;}}
        internal ulong DenialRevision {get{return state.DenialRevision;}}
        internal void NetworkChanged(bool reachable) {state.NetworkChanged(reachable);}
        internal void CancelAttempt() {state.CancelAttempt();}

        // Optional application-owned durable lease exchange. It runs in
        // the same physical native slot, before the online decision becomes
        // admissible. It may retain the initial verified metadata only
        // following a recorded transient failure (never a denial/trust error).
        internal delegate LicenseStatus VerifiedOnlineFollowup(NativeLicenseClient sdk,WindowsDeviceKey key,
            byte[] cardBytes,LicenseMetadata verified,out LicenseMetadata result,
            out NativeLicenseClient.DenialReason reason,out ulong denialRevision);

        internal Task<bool> VerifyAsync(LicenseOperation operation,ulong minimumRevision=0,
            VerifiedOnlineFollowup followup=null)
        {
            lock(gate)
            {
                if(closing || pending!=null) return null;
                AuthorizationAttempt ticket=state.TryBegin(operation,minimumRevision);
                if(ticket==null) return null;
                try
                {
                    pending=Task.Factory.StartNew(delegate
                    {
                        LicenseStatus status=LicenseStatus.InternalFailure;
                        LicenseMetadata result=null;
                        NativeLicenseClient.DenialReason reason=NativeLicenseClient.DenialReason.Unspecified;
                        ulong negativeRevision=0;
                        try
                        {
                            status=signedDecision?client.AuthorizeDecision(operation,card,device,out result,out reason,out negativeRevision):
                                client.Authorize(operation,card,device,out result);
                            if(status==LicenseStatus.Ok&&followup!=null&&state.CanFollowUp(ticket,result))
                            {
                                LicenseMetadata initial=result;
                                status=followup(client,device,card,initial,out result,out reason,out negativeRevision);
                                if(status==LicenseStatus.Denied&&negativeRevision!=0&&negativeRevision<initial.Revision)
                                {status=LicenseStatus.UntrustedResponse;result=null;reason=NativeLicenseClient.DenialReason.Unspecified;negativeRevision=0;}
                                if(status==LicenseStatus.Ok&&(result==null||result.Revision<initial.Revision))
                                {status=LicenseStatus.UntrustedResponse;result=null;}
                            }
                        }
                        catch(Exception) {status=LicenseStatus.InternalFailure;result=null;reason=NativeLicenseClient.DenialReason.Unspecified;negativeRevision=0;}
                        lock(gate)
                        {
                            try {return state.Complete(ticket,status,result,(AuthorizationDenialReason)reason,negativeRevision);}
                            finally
                            {
                                pending=null;
                                if(closing) Release();
                            }
                        }
                    },CancellationToken.None,TaskCreationOptions.None,TaskScheduler.Default);
                    return pending;
                }
                catch
                {
                    state.Complete(ticket,LicenseStatus.InternalFailure,null);
                    throw;
                }
            }
        }

        private void Release()
        {
            if(card!=null) {Array.Clear(card,0,card.Length);card=null;}
            if(device!=null) {device.Dispose();device=null;}
        }
        // Returns immediately; native call cannot yet be interrupted. Its
        // completion is invalidated, and handles are released only after it
        // returns. App should not block the UI thread waiting for disposal.
        public void Dispose()
        {
            lock(gate)
            {
                if(closing) return;
                closing=true;state.Shutdown();
                if(pending==null) Release();
            }
        }
    }
}
