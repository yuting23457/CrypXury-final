using CrypTool.Plugins.TLSShared;

namespace CrypTool.Plugins.TLS13SessionExport
{
    public sealed class TLS13SessionExportBuildResult
    {
        public TLS13SessionState SessionState { get; internal set; }
        public string FileContent { get; internal set; }
        public TLS13CipherSuite CipherSuite { get; internal set; }
        public TLS13CipherSuiteParameters CipherSuiteParameters
        {
            get;
            internal set;
        }
    }

    public static class TLS13SessionExportBuilder
    {
        public static TLS13SessionExportBuildResult Build(
            byte[] clientApplicationKey,
            byte[] clientApplicationIv,
            byte[] serverApplicationKey,
            byte[] serverApplicationIv,
            byte[] handshakeTranscriptThroughServerFinished)
        {
            TLS13CipherSuite cipherSuite =
                TLS13CipherSuiteInfo.ResolveNegotiatedFromTranscript(
                    handshakeTranscriptThroughServerFinished);
            TLS13CipherSuiteParameters parameters =
                TLS13CipherSuiteInfo.GetParameters(cipherSuite);
            TLS13SessionState state = TLS13SessionStateCodec.Create(
                parameters.CodePoint,
                clientApplicationKey,
                clientApplicationIv,
                serverApplicationKey,
                serverApplicationIv);

            return new TLS13SessionExportBuildResult
            {
                SessionState = state,
                FileContent = TLS13SessionStateCodec.Serialize(state),
                CipherSuite = cipherSuite,
                CipherSuiteParameters = parameters
            };
        }
    }
}
