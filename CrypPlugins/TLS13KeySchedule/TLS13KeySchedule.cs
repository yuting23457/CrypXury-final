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

namespace CrypTool.Plugins.TLS13KeySchedule
{
    [PluginInfo(
        "TLS 1.3 Standard Key Schedule",
        "Perform P-256 or P-384 ECDHE and derive TLS 1.3 handshake traffic secrets",
        "TLS13KeySchedule/userdoc.xml",
        new[] { "CrypWin/images/default.png" })]
    [ComponentCategory(ComponentCategory.Protocols)]
    public class TLS13KeySchedule : ICrypComponent
    {
        private ECPrivateKeyParameters clientEphemeralPrivateState;
        private byte[] clientKeySharePublic;
        private ECPrivateKeyParameters serverEphemeralPrivateState;
        private byte[] serverKeySharePublic;
        private byte[] clientHelloBytes;
        private byte[] serverHelloBytes;
        private byte[] ecdheSharedSecret;
        private bool ecdheAgreementVerified;
        private byte[] earlySecret;
        private byte[] derivedSecret;
        private byte[] handshakeSecret;
        private byte[] clientHandshakeTrafficSecret;
        private byte[] serverHandshakeTrafficSecret;
        private byte[] clientHandshakeKey;
        private byte[] clientHandshakeIV;
        private byte[] serverHandshakeKey;
        private byte[] serverHandshakeIV;
        private byte[] transcriptHashAfterServerHello;
        private string keyScheduleSummary;

        [PropertyInfo(Direction.InputData,
            "Client Ephemeral Private State",
            "Opaque BouncyCastle private key object from TLS13ClientHello for the negotiated named group",
            true)]
        public ECPrivateKeyParameters ClientEphemeralPrivateState
        {
            get { return clientEphemeralPrivateState; }
            set
            {
                clientEphemeralPrivateState = value;
                OnPropertyChanged("ClientEphemeralPrivateState");
            }
        }

        [PropertyInfo(Direction.InputData,
            "Client KeyShare Public",
            "Uncompressed client public point for the negotiated named group: 0x04 || X || Y",
            true)]
        public byte[] ClientKeySharePublic
        {
            get { return clientKeySharePublic; }
            set
            {
                clientKeySharePublic = TLSBinary.CopyOrEmpty(value);
                OnPropertyChanged("ClientKeySharePublic");
            }
        }

        [PropertyInfo(Direction.InputData,
            "Server Ephemeral Private State",
            "Opaque BouncyCastle private key object from TLS13ServerHello for the negotiated named group",
            true)]
        public ECPrivateKeyParameters ServerEphemeralPrivateState
        {
            get { return serverEphemeralPrivateState; }
            set
            {
                serverEphemeralPrivateState = value;
                OnPropertyChanged("ServerEphemeralPrivateState");
            }
        }

        [PropertyInfo(Direction.InputData,
            "Server KeyShare Public",
            "Uncompressed server public point for the negotiated named group: 0x04 || X || Y",
            true)]
        public byte[] ServerKeySharePublic
        {
            get { return serverKeySharePublic; }
            set
            {
                serverKeySharePublic = TLSBinary.CopyOrEmpty(value);
                OnPropertyChanged("ServerKeySharePublic");
            }
        }

        [PropertyInfo(Direction.InputData,
            "ClientHello Bytes",
            "Exact serialized TLS 1.3 ClientHello Handshake message",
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

        [PropertyInfo(Direction.InputData,
            "ServerHello Bytes",
            "Exact serialized TLS 1.3 ServerHello Handshake message",
            true)]
        public byte[] ServerHelloBytes
        {
            get { return serverHelloBytes; }
            set
            {
                serverHelloBytes = TLSBinary.CopyOrEmpty(value);
                OnPropertyChanged("ServerHelloBytes");
            }
        }

        [PropertyInfo(Direction.OutputData,
            "ECDHE Shared Secret",
            "Normalized ECDHE shared secret for the named group negotiated in ClientHello and ServerHello",
            false)]
        public byte[] ECDHESharedSecret
        {
            get { return ecdheSharedSecret; }
            private set
            {
                ecdheSharedSecret = TLSBinary.CopyOrEmpty(value);
                OnPropertyChanged("ECDHESharedSecret");
            }
        }

        [PropertyInfo(Direction.OutputData,
            "ECDHE Agreement Verified",
            "True only when client-side and server-side ECDHE results match",
            false)]
        public bool ECDHEAgreementVerified
        {
            get { return ecdheAgreementVerified; }
            private set
            {
                ecdheAgreementVerified = value;
                OnPropertyChanged("ECDHEAgreementVerified");
            }
        }

        [PropertyInfo(Direction.OutputData,
            "Early Secret",
            "TLS 1.3 no-PSK Early Secret derived with HKDF-Extract",
            false)]
        public byte[] EarlySecret
        {
            get { return earlySecret; }
            private set
            {
                earlySecret = TLSBinary.CopyOrEmpty(value);
                OnPropertyChanged("EarlySecret");
            }
        }

        [PropertyInfo(Direction.OutputData,
            "Derived Secret",
            "TLS 1.3 derived secret between Early Secret and Handshake Secret",
            false)]
        public byte[] DerivedSecret
        {
            get { return derivedSecret; }
            private set
            {
                derivedSecret = TLSBinary.CopyOrEmpty(value);
                OnPropertyChanged("DerivedSecret");
            }
        }

        [PropertyInfo(Direction.OutputData,
            "Handshake Secret",
            "TLS 1.3 Handshake Secret from ECDHE input keying material",
            false)]
        public byte[] HandshakeSecret
        {
            get { return handshakeSecret; }
            private set
            {
                handshakeSecret = TLSBinary.CopyOrEmpty(value);
                OnPropertyChanged("HandshakeSecret");
            }
        }

        [PropertyInfo(Direction.OutputData,
            "Client Handshake Traffic Secret",
            "client_handshake_traffic_secret_0",
            false)]
        public byte[] ClientHandshakeTrafficSecret
        {
            get { return clientHandshakeTrafficSecret; }
            private set
            {
                clientHandshakeTrafficSecret = TLSBinary.CopyOrEmpty(value);
                OnPropertyChanged("ClientHandshakeTrafficSecret");
            }
        }

        [PropertyInfo(Direction.OutputData,
            "Server Handshake Traffic Secret",
            "server_handshake_traffic_secret_0",
            false)]
        public byte[] ServerHandshakeTrafficSecret
        {
            get { return serverHandshakeTrafficSecret; }
            private set
            {
                serverHandshakeTrafficSecret = TLSBinary.CopyOrEmpty(value);
                OnPropertyChanged("ServerHandshakeTrafficSecret");
            }
        }

        [PropertyInfo(Direction.OutputData,
            "Client Handshake Key",
            "Negotiated AES-GCM client handshake write key, provisional future Record integration output",
            false)]
        public byte[] ClientHandshakeKey
        {
            get { return clientHandshakeKey; }
            private set
            {
                clientHandshakeKey = TLSBinary.CopyOrEmpty(value);
                OnPropertyChanged("ClientHandshakeKey");
            }
        }

        [PropertyInfo(Direction.OutputData,
            "Client Handshake IV",
            "Client handshake write IV, provisional future Record integration output",
            false)]
        public byte[] ClientHandshakeIV
        {
            get { return clientHandshakeIV; }
            private set
            {
                clientHandshakeIV = TLSBinary.CopyOrEmpty(value);
                OnPropertyChanged("ClientHandshakeIV");
            }
        }

        [PropertyInfo(Direction.OutputData,
            "Server Handshake Key",
            "Negotiated AES-GCM server handshake write key, provisional future Record integration output",
            false)]
        public byte[] ServerHandshakeKey
        {
            get { return serverHandshakeKey; }
            private set
            {
                serverHandshakeKey = TLSBinary.CopyOrEmpty(value);
                OnPropertyChanged("ServerHandshakeKey");
            }
        }

        [PropertyInfo(Direction.OutputData,
            "Server Handshake IV",
            "Server handshake write IV, provisional future Record integration output",
            false)]
        public byte[] ServerHandshakeIV
        {
            get { return serverHandshakeIV; }
            private set
            {
                serverHandshakeIV = TLSBinary.CopyOrEmpty(value);
                OnPropertyChanged("ServerHandshakeIV");
            }
        }

        [PropertyInfo(Direction.OutputData,
            "Transcript Hash After ServerHello",
            "Negotiated cipher-suite hash over exact ClientHello || ServerHello Handshake messages",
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
            "Key Schedule Summary",
            "Educational summary of the TLS 1.3 ECDHE and handshake key schedule",
            false)]
        public string KeyScheduleSummary
        {
            get { return keyScheduleSummary; }
            private set
            {
                keyScheduleSummary = value ?? "";
                OnPropertyChanged("KeyScheduleSummary");
            }
        }

        public ISettings Settings
        {
            get { return null; }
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
                TLS13KeyScheduleResult result =
                    TLS13KeyScheduleBuilder.Build(
                        clientEphemeralPrivateState,
                        clientKeySharePublic,
                        serverEphemeralPrivateState,
                        serverKeySharePublic,
                        clientHelloBytes,
                        serverHelloBytes);

                ECDHESharedSecret = result.ECDHESharedSecret;
                ECDHEAgreementVerified = result.ECDHEAgreementVerified;
                EarlySecret = result.EarlySecret;
                DerivedSecret = result.DerivedSecret;
                HandshakeSecret = result.HandshakeSecret;
                ClientHandshakeTrafficSecret =
                    result.ClientHandshakeTrafficSecret;
                ServerHandshakeTrafficSecret =
                    result.ServerHandshakeTrafficSecret;
                ClientHandshakeKey = result.ClientHandshakeKey;
                ClientHandshakeIV = result.ClientHandshakeIV;
                ServerHandshakeKey = result.ServerHandshakeKey;
                ServerHandshakeIV = result.ServerHandshakeIV;
                TranscriptHashAfterServerHello =
                    result.TranscriptHashAfterServerHello;
                KeyScheduleSummary = BuildSummary(result);

                ProgressChanged(1, 1);
            }
            catch (Exception ex)
            {
                ResetOutputs();
                KeyScheduleSummary =
                    "TLS 1.3 Key Schedule failed." +
                    Environment.NewLine +
                    "Error: " + ex.Message +
                    Environment.NewLine +
                    "Future Alert integration may map this validation failure to an RFC-compatible alert.";
                GuiLogMessage(
                    "TLS 1.3 Key Schedule failed: " + ex.Message,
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

        private string BuildSummary(TLS13KeyScheduleResult result)
        {
            StringBuilder builder = new StringBuilder();
            builder.AppendLine("Protocol semantic version: TLS 1.3");
            TLS13CipherSuiteParameters suite =
                TLS13CipherSuiteInfo.GetParameters(result.CipherSuite);
            builder.AppendLine(
                "Cipher suite: " + suite.Name +
                " (0x" + suite.CodePoint.ToString("X4") + ")");
            builder.AppendLine(
                "Named group: " +
                TLS13NamedGroupInfo.GetDisplayName(result.NamedGroup) +
                " (0x" +
                TLS13NamedGroupInfo.GetCodePoint(result.NamedGroup).ToString("X4") +
                ")");
            builder.AppendLine("Hash: " + suite.HashName);
            builder.AppendLine("PSK mode: none; no-PSK zero input is used for Early Secret.");
            builder.AppendLine("ECDHE agreement verified: " + result.ECDHEAgreementVerified);
            builder.AppendLine("ECDHE shared secret length: " + result.ECDHESharedSecret.Length + " bytes");
            builder.AppendLine("Transcript checkpoint: ClientHello || ServerHello");
            builder.AppendLine("Transcript hash length: " + result.TranscriptHashAfterServerHello.Length + " bytes");
            builder.AppendLine("Early Secret length: " + result.EarlySecret.Length + " bytes");
            builder.AppendLine("Derived Secret length: " + result.DerivedSecret.Length + " bytes");
            builder.AppendLine("Handshake Secret length: " + result.HandshakeSecret.Length + " bytes");
            builder.AppendLine("client_handshake_traffic_secret_0 length: " + result.ClientHandshakeTrafficSecret.Length + " bytes");
            builder.AppendLine("server_handshake_traffic_secret_0 length: " + result.ServerHandshakeTrafficSecret.Length + " bytes");
            builder.AppendLine("client handshake key length: " + result.ClientHandshakeKey.Length + " bytes");
            builder.AppendLine("client handshake IV length: " + result.ClientHandshakeIV.Length + " bytes");
            builder.AppendLine("server handshake key length: " + result.ServerHandshakeKey.Length + " bytes");
            builder.AppendLine("server handshake IV length: " + result.ServerHandshakeIV.Length + " bytes");
            builder.AppendLine("Handshake keys and IVs are provisional future Record integration outputs.");
            builder.AppendLine("Application traffic secrets are intentionally not derived in this phase.");
            builder.AppendLine("Finished verify_data is intentionally not generated in this phase.");

            return builder.ToString().TrimEnd();
        }

        private void ResetOutputs()
        {
            ECDHESharedSecret = new byte[0];
            ECDHEAgreementVerified = false;
            EarlySecret = new byte[0];
            DerivedSecret = new byte[0];
            HandshakeSecret = new byte[0];
            ClientHandshakeTrafficSecret = new byte[0];
            ServerHandshakeTrafficSecret = new byte[0];
            ClientHandshakeKey = new byte[0];
            ClientHandshakeIV = new byte[0];
            ServerHandshakeKey = new byte[0];
            ServerHandshakeIV = new byte[0];
            TranscriptHashAfterServerHello = new byte[0];
            KeyScheduleSummary = "";
        }

        private bool HasRequiredInputs()
        {
            return clientEphemeralPrivateState != null &&
                clientKeySharePublic != null &&
                clientKeySharePublic.Length > 0 &&
                serverEphemeralPrivateState != null &&
                serverKeySharePublic != null &&
                serverKeySharePublic.Length > 0 &&
                clientHelloBytes != null &&
                clientHelloBytes.Length > 0 &&
                serverHelloBytes != null &&
                serverHelloBytes.Length > 0;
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
