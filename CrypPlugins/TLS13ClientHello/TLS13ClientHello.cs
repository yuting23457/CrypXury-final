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

namespace CrypTool.Plugins.TLS13ClientHello
{
    [PluginInfo(
        "TLS 1.3 Standard ClientHello",
        "Construct a standards-based TLS 1.3 ClientHello Handshake message",
        "TLS13ClientHello/userdoc.xml",
        new[] { "CrypWin/images/default.png" })]
    [ComponentCategory(ComponentCategory.Protocols)]
    public class TLS13ClientHello : ICrypComponent
    {
        private readonly TLS13ClientHelloSettings settings =
            new TLS13ClientHelloSettings();

        private byte[] clientHelloBytes;
        private string clientHelloBase64;
        private string clientHelloSummary;
        private byte[] clientKeySharePublic;
        private ECPrivateKeyParameters clientEphemeralPrivateState;
        private byte[] transcriptHashAfterClientHello;
        private string transcriptHashAfterClientHelloBase64;

        [PropertyInfo(Direction.OutputData,
            "ClientHello Bytes",
            "Serialized TLS Handshake message: HandshakeType || uint24 length || ClientHello body",
            false)]
        public byte[] ClientHelloBytes
        {
            get { return clientHelloBytes; }
            private set
            {
                clientHelloBytes = TLSBinary.CopyOrEmpty(value);
                OnPropertyChanged("ClientHelloBytes");
            }
        }

        [PropertyInfo(Direction.OutputData,
            "ClientHello Base64",
            "Base64 encoding of the exact ClientHello Bytes output",
            false)]
        public string ClientHelloBase64
        {
            get { return clientHelloBase64; }
            private set
            {
                clientHelloBase64 = value ?? "";
                OnPropertyChanged("ClientHelloBase64");
            }
        }

        [PropertyInfo(Direction.OutputData,
            "ClientHello Summary",
            "Educational summary of the TLS 1.3 ClientHello fields",
            false)]
        public string ClientHelloSummary
        {
            get { return clientHelloSummary; }
            private set
            {
                clientHelloSummary = value ?? "";
                OnPropertyChanged("ClientHelloSummary");
            }
        }

        [PropertyInfo(Direction.OutputData,
            "Client KeyShare Public",
            "Uncompressed ECDHE public point for the selected named group: 0x04 || X || Y",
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
            "Client Ephemeral Private State",
            "Opaque BouncyCastle private key object for the selected TLS 1.3 ECDHE named group",
            false)]
        public ECPrivateKeyParameters ClientEphemeralPrivateState
        {
            get { return clientEphemeralPrivateState; }
            private set
            {
                clientEphemeralPrivateState = value;
                OnPropertyChanged("ClientEphemeralPrivateState");
            }
        }

        [PropertyInfo(Direction.OutputData,
            "Transcript Hash After ClientHello",
            "Negotiated cipher-suite hash over the exact serialized ClientHello Handshake message",
            false)]
        public byte[] TranscriptHashAfterClientHello
        {
            get { return transcriptHashAfterClientHello; }
            private set
            {
                transcriptHashAfterClientHello = TLSBinary.CopyOrEmpty(value);
                OnPropertyChanged("TranscriptHashAfterClientHello");
            }
        }

        [PropertyInfo(Direction.OutputData,
            "Transcript Hash Base64",
            "Base64 encoding of Transcript Hash After ClientHello",
            false)]
        public string TranscriptHashAfterClientHelloBase64
        {
            get { return transcriptHashAfterClientHelloBase64; }
            private set
            {
                transcriptHashAfterClientHelloBase64 = value ?? "";
                OnPropertyChanged("TranscriptHashAfterClientHelloBase64");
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

            try
            {
                TLS13ClientHelloBuildResult result =
                    TLS13ClientHelloBuilder.Build(
                        settings.ServerName,
                        settings.NamedGroup,
                        settings.CipherSuite,
                        settings.SignatureScheme);

                ClientHelloBytes = result.ClientHelloBytes;
                ClientHelloBase64 =
                    Convert.ToBase64String(result.ClientHelloBytes);
                ClientHelloSummary = BuildSummary(result);
                ClientKeySharePublic = result.ClientKeySharePublic;
                ClientEphemeralPrivateState =
                    result.ClientEphemeralPrivateState;
                TranscriptHashAfterClientHello =
                    result.TranscriptHashAfterClientHello;
                TranscriptHashAfterClientHelloBase64 =
                    Convert.ToBase64String(
                        result.TranscriptHashAfterClientHello);

                ProgressChanged(1, 1);
            }
            catch (Exception ex)
            {
                ResetOutputs();
                ClientHelloSummary =
                    "TLS 1.3 ClientHello construction failed." +
                    Environment.NewLine +
                    "Error: " + ex.Message;
                GuiLogMessage(
                    "TLS 1.3 ClientHello construction failed: " + ex.Message,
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

        private string BuildSummary(TLS13ClientHelloBuildResult result)
        {
            StringBuilder builder = new StringBuilder();
            builder.AppendLine("Protocol semantic version: TLS 1.3");
            builder.AppendLine("Handshake message: client_hello (0x01)");
            builder.AppendLine("legacy_version: 0x0303");
            builder.AppendLine("legacy_session_id: empty (not TLS 1.3 session resumption)");
            builder.AppendLine("random length: " + result.ClientRandom.Length + " bytes");
            TLS13CipherSuiteParameters suite =
                TLS13CipherSuiteInfo.GetParameters(result.CipherSuite);
            builder.AppendLine(
                "cipher_suites: " + suite.Name +
                " (0x" + suite.CodePoint.ToString("X4") + ")");
            builder.AppendLine("Cipher suite hash: " + suite.HashName);
            builder.AppendLine("legacy_compression_methods: 0x00");
            builder.AppendLine("supported_versions: TLS 1.3 (0x0304)");
            builder.AppendLine(
                "supported_groups: " +
                TLS13NamedGroupInfo.GetDisplayName(result.NamedGroup) +
                " (0x" +
                TLS13NamedGroupInfo.GetCodePoint(result.NamedGroup).ToString("X4") +
                ")");
            TLS13SignatureSchemeParameters signatureScheme =
                TLS13SignatureSchemeInfo.GetParameters(result.SignatureScheme);
            builder.AppendLine(
                "signature_algorithms: " + signatureScheme.Name +
                " (0x" + signatureScheme.CodePoint.ToString("X4") + ")");
            builder.AppendLine(
                "key_share group: " +
                TLS13NamedGroupInfo.GetDisplayName(result.NamedGroup) +
                " (0x" +
                TLS13NamedGroupInfo.GetCodePoint(result.NamedGroup).ToString("X4") +
                ")");
            builder.AppendLine("key_share public length: " + result.ClientKeySharePublic.Length + " bytes");
            builder.AppendLine("key_share public format: uncompressed EC point (0x04 || X || Y)");
            builder.AppendLine("SNI: " + (result.HasServerName ? result.ServerName : "omitted"));
            builder.AppendLine("ClientHello body length: " + result.BodyLength + " bytes");
            builder.AppendLine("total serialized Handshake length: " + result.ClientHelloBytes.Length + " bytes");
            builder.AppendLine("Output is a TLS Handshake message, not a TLS Record.");

            return builder.ToString().TrimEnd();
        }

        private void ResetOutputs()
        {
            ClientHelloBytes = new byte[0];
            ClientHelloBase64 = "";
            ClientHelloSummary = "";
            ClientKeySharePublic = new byte[0];
            ClientEphemeralPrivateState = null;
            TranscriptHashAfterClientHello = new byte[0];
            TranscriptHashAfterClientHelloBase64 = "";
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
