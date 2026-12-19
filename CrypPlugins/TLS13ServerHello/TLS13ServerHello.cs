/*
   Copyright CrypTool 2 Team <ct2contact@cryptool.org>

   Licensed under the Apache License, Version 2.0 (the "License");
   you may not use this file except in compliance with the License.
   You may obtain a copy of the License at

       http://www.apache.org/licenses/LICENSE-2.0

   Unless required by applicable law or agreed to in writing, software
   distributed under the License is distributed on an "AS IS" BASIS,
   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
   See the License for the specific language governing permissions and
   limitations under the License.
*/
using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using CrypTool.Plugins.TLSShared;
using Org.BouncyCastle.Crypto.Parameters;
using System;
using System.ComponentModel;
using System.Text;
using System.Windows.Controls;

namespace CrypTool.Plugins.TLS13ServerHello
{
    [PluginInfo(
        "TLS 1.3 Standard ServerHello",
        "Validate a TLS 1.3 ClientHello and construct a standards-based ServerHello Handshake message",
        "TLS13ServerHello/userdoc.xml",
        new[] { "CrypWin/images/default.png" })]
    [ComponentCategory(ComponentCategory.Protocols)]
    public class TLS13ServerHello : ICrypComponent
    {
        private readonly TLS13ServerHelloSettings settings =
            new TLS13ServerHelloSettings();

        private byte[] clientHelloBytes;
        private byte[] serverHelloBytes;
        private string serverHelloBase64;
        private string serverHelloSummary;
        private byte[] serverKeySharePublic;
        private ECPrivateKeyParameters serverEphemeralPrivateState;
        private byte[] clientKeySharePublic;
        private byte[] transcriptHashAfterServerHello;
        private string transcriptHashAfterServerHelloBase64;

        [PropertyInfo(Direction.InputData,
            "ClientHello Bytes",
            "Serialized TLS 1.3 ClientHello Handshake message from TLS13ClientHello",
            true)]
        public byte[] ClientHelloBytes
        {
            get { return clientHelloBytes; }
            set
            {
                clientHelloBytes = TLSBinary.CopyOrEmpty(value);
                OnPropertyChanged("ClientHelloBytes");
            }
        }

        [PropertyInfo(Direction.OutputData,
            "ServerHello Bytes",
            "Serialized TLS Handshake message: HandshakeType || uint24 length || ServerHello body",
            false)]
        public byte[] ServerHelloBytes
        {
            get { return serverHelloBytes; }
            private set
            {
                serverHelloBytes = TLSBinary.CopyOrEmpty(value);
                OnPropertyChanged("ServerHelloBytes");
            }
        }

        [PropertyInfo(Direction.OutputData,
            "ServerHello Base64",
            "Base64 encoding of the exact ServerHello Bytes output",
            false)]
        public string ServerHelloBase64
        {
            get { return serverHelloBase64; }
            private set
            {
                serverHelloBase64 = value ?? "";
                OnPropertyChanged("ServerHelloBase64");
            }
        }

        [PropertyInfo(Direction.OutputData,
            "ServerHello Summary",
            "Educational summary of the TLS 1.3 ServerHello fields",
            false)]
        public string ServerHelloSummary
        {
            get { return serverHelloSummary; }
            private set
            {
                serverHelloSummary = value ?? "";
                OnPropertyChanged("ServerHelloSummary");
            }
        }

        [PropertyInfo(Direction.OutputData,
            "Server KeyShare Public",
            "Uncompressed ECDHE public point for the selected named group: 0x04 || X || Y",
            false)]
        public byte[] ServerKeySharePublic
        {
            get { return serverKeySharePublic; }
            private set
            {
                serverKeySharePublic = TLSBinary.CopyOrEmpty(value);
                OnPropertyChanged("ServerKeySharePublic");
            }
        }

        [PropertyInfo(Direction.OutputData,
            "Server Ephemeral Private State",
            "Opaque BouncyCastle private key object for the selected TLS 1.3 ECDHE named group",
            false)]
        public ECPrivateKeyParameters ServerEphemeralPrivateState
        {
            get { return serverEphemeralPrivateState; }
            private set
            {
                serverEphemeralPrivateState = value;
                OnPropertyChanged("ServerEphemeralPrivateState");
            }
        }

        [PropertyInfo(Direction.OutputData,
            "Client KeyShare Public",
            "Validated client public point for the selected named group parsed from ClientHello",
            false)]
        public byte[] ClientKeySharePublic
        {
            get { return clientKeySharePublic; }
            private set
            {
                clientKeySharePublic = TLSBinary.CopyOrEmpty(value);
                OnPropertyChanged("ClientKeySharePublic");
            }
        }

        [PropertyInfo(Direction.OutputData,
            "Transcript Hash After ServerHello",
            "Negotiated cipher-suite hash over exact serialized ClientHello || ServerHello Handshake messages",
            false)]
        public byte[] TranscriptHashAfterServerHello
        {
            get { return transcriptHashAfterServerHello; }
            private set
            {
                transcriptHashAfterServerHello = TLSBinary.CopyOrEmpty(value);
                OnPropertyChanged("TranscriptHashAfterServerHello");
            }
        }

        [PropertyInfo(Direction.OutputData,
            "Transcript Hash Base64",
            "Base64 encoding of Transcript Hash After ServerHello",
            false)]
        public string TranscriptHashAfterServerHelloBase64
        {
            get { return transcriptHashAfterServerHelloBase64; }
            private set
            {
                transcriptHashAfterServerHelloBase64 = value ?? "";
                OnPropertyChanged("TranscriptHashAfterServerHelloBase64");
            }
        }

        public ISettings Settings
        {
            get { return settings; }
        }

        public UserControl Presentation
        {
            get { return null; }
        }

        public void Execute()
        {
            ProgressChanged(0, 1);

            if (!HasRequiredInputs())
            {
                return;
            }

            try
            {
                TLS13ServerHelloBuildResult result =
                    TLS13ServerHelloBuilder.Build(
                        clientHelloBytes,
                        settings.NamedGroup,
                        settings.CipherSuite);

                ServerHelloBytes = result.ServerHelloBytes;
                ServerHelloBase64 =
                    Convert.ToBase64String(result.ServerHelloBytes);
                ServerHelloSummary = BuildSummary(result);
                ServerKeySharePublic = result.ServerKeySharePublic;
                ServerEphemeralPrivateState =
                    result.ServerEphemeralPrivateState;
                ClientKeySharePublic = result.ClientKeySharePublic;
                TranscriptHashAfterServerHello =
                    result.TranscriptHashAfterServerHello;
                TranscriptHashAfterServerHelloBase64 =
                    Convert.ToBase64String(
                        result.TranscriptHashAfterServerHello);

                ProgressChanged(1, 1);
            }
            catch (Exception ex)
            {
                ResetOutputs();
                ServerHelloSummary =
                    "TLS 1.3 ServerHello construction failed." +
                    Environment.NewLine +
                    "Error: " + ex.Message +
                    Environment.NewLine +
                    "Future Alert integration may map this validation failure to an RFC-compatible alert.";
                GuiLogMessage(
                    "TLS 1.3 ServerHello construction failed: " + ex.Message,
                    NotificationLevel.Error);
                ProgressChanged(1, 1);
            }
        }

        public void Initialize()
        {
        }

        public void Dispose()
        {
        }

        public void PreExecution()
        {
        }

        public void PostExecution()
        {
        }

        public void Stop()
        {
        }

        public event StatusChangedEventHandler OnPluginStatusChanged;
        public event GuiLogNotificationEventHandler OnGuiLogNotificationOccured;
        public event PluginProgressChangedEventHandler OnPluginProgressChanged;
        public event PropertyChangedEventHandler PropertyChanged;

        private string BuildSummary(TLS13ServerHelloBuildResult result)
        {
            StringBuilder builder = new StringBuilder();
            builder.AppendLine("Protocol semantic version: TLS 1.3");
            builder.AppendLine("Handshake message: server_hello (0x02)");
            builder.AppendLine("legacy_version: 0x0303");
            builder.AppendLine("server random length: " + result.ServerRandom.Length + " bytes");
            builder.AppendLine("legacy_session_id_echo length: " + result.LegacySessionIdEcho.Length + " bytes");
            TLS13CipherSuiteParameters suite =
                TLS13CipherSuiteInfo.GetParameters(result.CipherSuite);
            builder.AppendLine(
                "selected cipher: " + suite.Name +
                " (0x" + suite.CodePoint.ToString("X4") + ")");
            builder.AppendLine("Cipher suite hash: " + suite.HashName);
            builder.AppendLine("legacy_compression_method: 0x00");
            builder.AppendLine("supported_versions selected: TLS 1.3 (0x0304)");
            builder.AppendLine(
                "selected key_share group: " +
                TLS13NamedGroupInfo.GetDisplayName(result.NamedGroup) +
                " (0x" +
                TLS13NamedGroupInfo.GetCodePoint(result.NamedGroup).ToString("X4") +
                ")");
            builder.AppendLine("server public key_share length: " + result.ServerKeySharePublic.Length + " bytes");
            builder.AppendLine("server public key_share format: uncompressed EC point (0x04 || X || Y)");
            builder.AppendLine("validated client key_share length: " + result.ClientKeySharePublic.Length + " bytes");
            builder.AppendLine("ServerHello body length: " + result.BodyLength + " bytes");
            builder.AppendLine("total serialized Handshake length: " + result.ServerHelloBytes.Length + " bytes");
            builder.AppendLine("Output is a TLS Handshake message, not a TLS Record.");
            builder.AppendLine("ECDHE shared-secret calculation is intentionally deferred.");

            return builder.ToString().TrimEnd();
        }

        private void ResetOutputs()
        {
            ServerHelloBytes = new byte[0];
            ServerHelloBase64 = "";
            ServerHelloSummary = "";
            ServerKeySharePublic = new byte[0];
            ServerEphemeralPrivateState = null;
            ClientKeySharePublic = new byte[0];
            TranscriptHashAfterServerHello = new byte[0];
            TranscriptHashAfterServerHelloBase64 = "";
        }

        private bool HasRequiredInputs()
        {
            return clientHelloBytes != null &&
                clientHelloBytes.Length > 0;
        }

        private void GuiLogMessage(string message, NotificationLevel logLevel)
        {
            EventsHelper.GuiLogMessage(
                OnGuiLogNotificationOccured,
                this,
                new GuiLogEventArgs(message, this, logLevel));
        }

        private void OnPropertyChanged(string name)
        {
            EventsHelper.PropertyChanged(
                PropertyChanged,
                this,
                new PropertyChangedEventArgs(name));
        }

        private void ProgressChanged(double value, double max)
        {
            EventsHelper.ProgressChanged(
                OnPluginProgressChanged,
                this,
                new PluginProgressEventArgs(value, max));
        }
    }
}
