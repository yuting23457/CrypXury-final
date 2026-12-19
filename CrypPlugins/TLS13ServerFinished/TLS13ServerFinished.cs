/*
   Copyright CrypTool 2 Team <ct2contact@cryptool.org>

   Licensed under the Apache License, Version 2.0 (the "License");
   You may not use this file except in compliance with the License.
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
using System;
using System.ComponentModel;
using System.Windows.Controls;

namespace CrypTool.Plugins.TLS13ServerFinished
{
    [PluginInfo(
        "TLS 1.3 Standard Server Finished",
        "Construct and verify the TLS 1.3 server Finished Handshake message",
        "TLS13ServerFinished/userdoc.xml",
        new[] { "CrypWin/images/default.png" })]
    [ComponentCategory(ComponentCategory.Protocols)]
    public class TLS13ServerFinished : ICrypComponent
    {
        private byte[] serverHandshakeTrafficSecret;
        private byte[] clientHelloBytes;
        private byte[] serverHelloBytes;
        private byte[] serverAuthenticationBytes;
        private byte[] transcriptHashAfterCertificateVerify;
        private byte[] serverFinishedBytes;
        private byte[] serverFinishedVerifyData;
        private byte[] serverFinishedKey;
        private byte[] transcriptHashAfterServerFinished;
        private byte[] handshakeTranscriptThroughServerFinished;
        private bool transcriptConsistencyVerified;
        private bool serverFinishedVerified;
        private string serverFinishedSummary;

        [PropertyInfo(Direction.InputData,
            "Server Handshake Traffic Secret",
            "server_handshake_traffic_secret_0 from TLS13KeySchedule",
            true)]
        public byte[] ServerHandshakeTrafficSecret
        {
            get { return serverHandshakeTrafficSecret; }
            set
            {
                serverHandshakeTrafficSecret = TLSBinary.CopyOrEmpty(value);
                OnPropertyChanged("ServerHandshakeTrafficSecret");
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

        [PropertyInfo(Direction.InputData,
            "Server Authentication Bytes",
            "EncryptedExtensions || Certificate || CertificateVerify",
            true)]
        public byte[] ServerAuthenticationBytes
        {
            get { return serverAuthenticationBytes; }
            set
            {
                serverAuthenticationBytes = TLSBinary.CopyOrEmpty(value);
                OnPropertyChanged("ServerAuthenticationBytes");
            }
        }

        [PropertyInfo(Direction.InputData,
            "Transcript Hash After CertificateVerify",
            "Negotiated cipher-suite hash over ClientHello || ServerHello || EncryptedExtensions || Certificate || CertificateVerify",
            true)]
        public byte[] TranscriptHashAfterCertificateVerify
        {
            get { return transcriptHashAfterCertificateVerify; }
            set
            {
                transcriptHashAfterCertificateVerify =
                    TLSBinary.CopyOrEmpty(value);
                OnPropertyChanged("TranscriptHashAfterCertificateVerify");
            }
        }

        [PropertyInfo(Direction.OutputData,
            "Server Finished Bytes",
            "Exact serialized TLS 1.3 Finished Handshake message",
            false)]
        public byte[] ServerFinishedBytes
        {
            get { return serverFinishedBytes; }
            private set
            {
                serverFinishedBytes = TLSBinary.CopyOrEmpty(value);
                OnPropertyChanged("ServerFinishedBytes");
            }
        }

        [PropertyInfo(Direction.OutputData,
            "Server Finished VerifyData",
            "TLS 1.3 server Finished verify_data with negotiated hash length",
            false)]
        public byte[] ServerFinishedVerifyData
        {
            get { return serverFinishedVerifyData; }
            private set
            {
                serverFinishedVerifyData = TLSBinary.CopyOrEmpty(value);
                OnPropertyChanged("ServerFinishedVerifyData");
            }
        }

        [PropertyInfo(Direction.OutputData,
            "Server Finished Key",
            "Sensitive server Finished key with negotiated hash length derived from server_handshake_traffic_secret_0",
            false)]
        public byte[] ServerFinishedKey
        {
            get { return serverFinishedKey; }
            private set
            {
                serverFinishedKey = TLSBinary.CopyOrEmpty(value);
                OnPropertyChanged("ServerFinishedKey");
            }
        }

        [PropertyInfo(Direction.OutputData,
            "Transcript Hash After Server Finished",
            "Negotiated cipher-suite hash over exact Handshake transcript through Server Finished",
            false)]
        public byte[] TranscriptHashAfterServerFinished
        {
            get { return transcriptHashAfterServerFinished; }
            private set
            {
                transcriptHashAfterServerFinished =
                    TLSBinary.CopyOrEmpty(value);
                OnPropertyChanged("TranscriptHashAfterServerFinished");
            }
        }

        [PropertyInfo(Direction.OutputData,
            "Handshake Transcript Through Server Finished",
            "Exact serialized Handshake transcript through Server Finished",
            false)]
        public byte[] HandshakeTranscriptThroughServerFinished
        {
            get { return handshakeTranscriptThroughServerFinished; }
            private set
            {
                handshakeTranscriptThroughServerFinished =
                    TLSBinary.CopyOrEmpty(value);
                OnPropertyChanged("HandshakeTranscriptThroughServerFinished");
            }
        }

        [PropertyInfo(Direction.OutputData,
            "Transcript Consistency Verified",
            "True when supplied Phase 5 transcript hash matches reconstructed transcript bytes",
            false)]
        public bool TranscriptConsistencyVerified
        {
            get { return transcriptConsistencyVerified; }
            private set
            {
                transcriptConsistencyVerified = value;
                OnPropertyChanged("TranscriptConsistencyVerified");
            }
        }

        [PropertyInfo(Direction.OutputData,
            "Server Finished Verified",
            "True when server Finished verify_data passes the internal HMAC self-check",
            false)]
        public bool ServerFinishedVerified
        {
            get { return serverFinishedVerified; }
            private set
            {
                serverFinishedVerified = value;
                OnPropertyChanged("ServerFinishedVerified");
            }
        }

        [PropertyInfo(Direction.OutputData,
            "Server Finished Summary",
            "Educational summary of the TLS 1.3 server Finished calculation",
            false)]
        public string ServerFinishedSummary
        {
            get { return serverFinishedSummary; }
            private set
            {
                serverFinishedSummary = value ?? "";
                OnPropertyChanged("ServerFinishedSummary");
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
                TLS13ServerFinishedResult result =
                    TLS13ServerFinishedBuilder.Build(
                        serverHandshakeTrafficSecret,
                        clientHelloBytes,
                        serverHelloBytes,
                        serverAuthenticationBytes,
                        transcriptHashAfterCertificateVerify);

                ServerFinishedBytes = result.ServerFinishedBytes;
                ServerFinishedVerifyData = result.ServerFinishedVerifyData;
                ServerFinishedKey = result.ServerFinishedKey;
                TranscriptHashAfterServerFinished =
                    result.TranscriptHashAfterServerFinished;
                HandshakeTranscriptThroughServerFinished =
                    result.HandshakeTranscriptThroughServerFinished;
                TranscriptConsistencyVerified =
                    result.TranscriptConsistencyVerified;
                ServerFinishedVerified = result.ServerFinishedVerified;
                ServerFinishedSummary = result.ServerFinishedSummary;

                ProgressChanged(1, 1);
            }
            catch (Exception ex)
            {
                ResetOutputs();
                ServerFinishedSummary =
                    "TLS 1.3 Server Finished failed." +
                    Environment.NewLine +
                    "Error: " + ex.Message +
                    Environment.NewLine +
                    "No TLS Alert message is generated by this component.";
                GuiLogMessage(
                    "TLS 1.3 Server Finished failed: " + ex.Message,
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

        private void ResetOutputs()
        {
            ServerFinishedBytes = new byte[0];
            ServerFinishedVerifyData = new byte[0];
            ServerFinishedKey = new byte[0];
            TranscriptHashAfterServerFinished = new byte[0];
            HandshakeTranscriptThroughServerFinished = new byte[0];
            TranscriptConsistencyVerified = false;
            ServerFinishedVerified = false;
            ServerFinishedSummary = "";
        }

        private bool HasRequiredInputs()
        {
            return serverHandshakeTrafficSecret != null &&
                serverHandshakeTrafficSecret.Length > 0 &&
                clientHelloBytes != null &&
                clientHelloBytes.Length > 0 &&
                serverHelloBytes != null &&
                serverHelloBytes.Length > 0 &&
                serverAuthenticationBytes != null &&
                serverAuthenticationBytes.Length > 0 &&
                transcriptHashAfterCertificateVerify != null &&
                transcriptHashAfterCertificateVerify.Length > 0;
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
