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
using System;
using System.ComponentModel;
using System.Windows.Controls;

namespace CrypTool.Plugins.TLS13ServerAuthentication
{
    [PluginInfo(
        "TLS 1.3 Standard Server Authentication",
        "Construct TLS 1.3 EncryptedExtensions, Certificate, and CertificateVerify messages",
        "TLS13ServerAuthentication/userdoc.xml",
        new[] { "CrypWin/images/default.png" })]
    [ComponentCategory(ComponentCategory.Protocols)]
    public class TLS13ServerAuthentication : ICrypComponent
    {
        private readonly TLS13ServerAuthenticationSettings settings =
            new TLS13ServerAuthenticationSettings();
        private byte[] clientHelloBytes;
        private byte[] serverHelloBytes;
        private string serverCertificateDerBase64;
        private string serverPrivateKeyText;
        private byte[] encryptedExtensionsBytes;
        private byte[] certificateBytes;
        private byte[] certificateVerifyBytes;
        private byte[] serverAuthenticationBytes;
        private byte[] transcriptHashAfterEncryptedExtensions;
        private byte[] transcriptHashAfterCertificate;
        private byte[] transcriptHashAfterCertificateVerify;
        private byte[] certificateVerifySignature;
        private bool certificateKeyPairVerified;
        private bool certificateVerifySignatureVerified;
        private string serverAuthenticationSummary;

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
            "Server Certificate DER Base64",
            "Base64-encoded DER X.509 server certificate",
            true)]
        public string ServerCertificateDerBase64
        {
            get { return serverCertificateDerBase64; }
            set { serverCertificateDerBase64 = value; }
        }

        [PropertyInfo(Direction.InputData,
            "Server Private Key Text",
            "Sensitive CrypXury ECDSA private key text compatible with the selected CertificateVerify signature scheme",
            true)]
        public string ServerPrivateKeyText
        {
            get { return serverPrivateKeyText; }
            set { serverPrivateKeyText = value; }
        }

        [PropertyInfo(Direction.OutputData,
            "EncryptedExtensions Bytes",
            "Exact serialized TLS 1.3 EncryptedExtensions Handshake message",
            false)]
        public byte[] EncryptedExtensionsBytes
        {
            get { return encryptedExtensionsBytes; }
            private set
            {
                encryptedExtensionsBytes = TLSBinary.CopyOrEmpty(value);
                OnPropertyChanged("EncryptedExtensionsBytes");
            }
        }

        [PropertyInfo(Direction.OutputData,
            "Certificate Bytes",
            "Exact serialized TLS 1.3 Certificate Handshake message",
            false)]
        public byte[] CertificateBytes
        {
            get { return certificateBytes; }
            private set
            {
                certificateBytes = TLSBinary.CopyOrEmpty(value);
                OnPropertyChanged("CertificateBytes");
            }
        }

        [PropertyInfo(Direction.OutputData,
            "CertificateVerify Bytes",
            "Exact serialized TLS 1.3 CertificateVerify Handshake message",
            false)]
        public byte[] CertificateVerifyBytes
        {
            get { return certificateVerifyBytes; }
            private set
            {
                certificateVerifyBytes = TLSBinary.CopyOrEmpty(value);
                OnPropertyChanged("CertificateVerifyBytes");
            }
        }

        [PropertyInfo(Direction.OutputData,
            "Server Authentication Bytes",
            "EncryptedExtensions || Certificate || CertificateVerify",
            false)]
        public byte[] ServerAuthenticationBytes
        {
            get { return serverAuthenticationBytes; }
            private set
            {
                serverAuthenticationBytes = TLSBinary.CopyOrEmpty(value);
                OnPropertyChanged("ServerAuthenticationBytes");
            }
        }

        [PropertyInfo(Direction.OutputData,
            "Transcript Hash After EncryptedExtensions",
            "Negotiated cipher-suite hash over ClientHello || ServerHello || EncryptedExtensions",
            false)]
        public byte[] TranscriptHashAfterEncryptedExtensions
        {
            get { return transcriptHashAfterEncryptedExtensions; }
            private set
            {
                transcriptHashAfterEncryptedExtensions =
                    TLSBinary.CopyOrEmpty(value);
                OnPropertyChanged("TranscriptHashAfterEncryptedExtensions");
            }
        }

        [PropertyInfo(Direction.OutputData,
            "Transcript Hash After Certificate",
            "Negotiated cipher-suite hash over ClientHello || ServerHello || EncryptedExtensions || Certificate",
            false)]
        public byte[] TranscriptHashAfterCertificate
        {
            get { return transcriptHashAfterCertificate; }
            private set
            {
                transcriptHashAfterCertificate =
                    TLSBinary.CopyOrEmpty(value);
                OnPropertyChanged("TranscriptHashAfterCertificate");
            }
        }

        [PropertyInfo(Direction.OutputData,
            "Transcript Hash After CertificateVerify",
            "Negotiated cipher-suite hash over ClientHello || ServerHello || EncryptedExtensions || Certificate || CertificateVerify",
            false)]
        public byte[] TranscriptHashAfterCertificateVerify
        {
            get { return transcriptHashAfterCertificateVerify; }
            private set
            {
                transcriptHashAfterCertificateVerify =
                    TLSBinary.CopyOrEmpty(value);
                OnPropertyChanged("TranscriptHashAfterCertificateVerify");
            }
        }

        [PropertyInfo(Direction.OutputData,
            "CertificateVerify Signature",
            "DER-encoded ECDSA signature carried inside CertificateVerify",
            false)]
        public byte[] CertificateVerifySignature
        {
            get { return certificateVerifySignature; }
            private set
            {
                certificateVerifySignature = TLSBinary.CopyOrEmpty(value);
                OnPropertyChanged("CertificateVerifySignature");
            }
        }

        [PropertyInfo(Direction.OutputData,
            "Certificate Key Pair Verified",
            "True when the private key matches the certificate public key",
            false)]
        public bool CertificateKeyPairVerified
        {
            get { return certificateKeyPairVerified; }
            private set
            {
                certificateKeyPairVerified = value;
                OnPropertyChanged("CertificateKeyPairVerified");
            }
        }

        [PropertyInfo(Direction.OutputData,
            "CertificateVerify Signature Verified",
            "True when the generated signature verifies with the certificate public key",
            false)]
        public bool CertificateVerifySignatureVerified
        {
            get { return certificateVerifySignatureVerified; }
            private set
            {
                certificateVerifySignatureVerified = value;
                OnPropertyChanged("CertificateVerifySignatureVerified");
            }
        }

        [PropertyInfo(Direction.OutputData,
            "Server Authentication Summary",
            "Educational summary of TLS 1.3 server authentication messages",
            false)]
        public string ServerAuthenticationSummary
        {
            get { return serverAuthenticationSummary; }
            private set
            {
                serverAuthenticationSummary = value ?? "";
                OnPropertyChanged("ServerAuthenticationSummary");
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
                TLS13ServerAuthenticationResult result =
                    TLS13ServerAuthenticationBuilder.Build(
                        clientHelloBytes,
                        serverHelloBytes,
                        serverCertificateDerBase64,
                        serverPrivateKeyText,
                        settings.SignatureScheme);

                EncryptedExtensionsBytes = result.EncryptedExtensionsBytes;
                CertificateBytes = result.CertificateBytes;
                CertificateVerifyBytes = result.CertificateVerifyBytes;
                ServerAuthenticationBytes = result.ServerAuthenticationBytes;
                TranscriptHashAfterEncryptedExtensions =
                    result.TranscriptHashAfterEncryptedExtensions;
                TranscriptHashAfterCertificate =
                    result.TranscriptHashAfterCertificate;
                TranscriptHashAfterCertificateVerify =
                    result.TranscriptHashAfterCertificateVerify;
                CertificateVerifySignature =
                    result.CertificateVerifySignature;
                CertificateKeyPairVerified =
                    result.CertificateKeyPairVerified;
                CertificateVerifySignatureVerified =
                    result.CertificateVerifySignatureVerified;
                ServerAuthenticationSummary =
                    result.ServerAuthenticationSummary;

                ProgressChanged(1, 1);
            }
            catch (Exception ex)
            {
                ResetOutputs();
                ServerAuthenticationSummary =
                    "TLS 1.3 Server Authentication failed." +
                    Environment.NewLine +
                    "Error: " + ex.Message +
                    Environment.NewLine +
                    "No TLS Alert message is generated by this component.";
                GuiLogMessage(
                    "TLS 1.3 Server Authentication failed: " + ex.Message,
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
            EncryptedExtensionsBytes = new byte[0];
            CertificateBytes = new byte[0];
            CertificateVerifyBytes = new byte[0];
            ServerAuthenticationBytes = new byte[0];
            TranscriptHashAfterEncryptedExtensions = new byte[0];
            TranscriptHashAfterCertificate = new byte[0];
            TranscriptHashAfterCertificateVerify = new byte[0];
            CertificateVerifySignature = new byte[0];
            CertificateKeyPairVerified = false;
            CertificateVerifySignatureVerified = false;
            ServerAuthenticationSummary = "";
        }

        private bool HasRequiredInputs()
        {
            return clientHelloBytes != null &&
                clientHelloBytes.Length > 0 &&
                serverHelloBytes != null &&
                serverHelloBytes.Length > 0 &&
                !string.IsNullOrWhiteSpace(serverCertificateDerBase64) &&
                !string.IsNullOrWhiteSpace(serverPrivateKeyText);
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
            if (PropertyChanged != null)
            {
                PropertyChanged(this, new PropertyChangedEventArgs(name));
            }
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
