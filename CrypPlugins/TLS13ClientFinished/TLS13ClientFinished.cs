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

namespace CrypTool.Plugins.TLS13ClientFinished
{
    [PluginInfo(
        "TLS 1.3 Standard Client Finished",
        "Construct and verify the TLS 1.3 client Finished Handshake message",
        "TLS13ClientFinished/userdoc.xml",
        new[] { "CrypWin/images/default.png" })]
    [ComponentCategory(ComponentCategory.Protocols)]
    public class TLS13ClientFinished : ICrypComponent
    {
        private byte[] clientHandshakeTrafficSecret;
        private byte[] handshakeTranscriptThroughServerFinished;
        private byte[] transcriptHashAfterServerFinished;
        private byte[] clientFinishedBytes;
        private byte[] clientFinishedVerifyData;
        private byte[] clientFinishedKey;
        private byte[] transcriptHashAfterClientFinished;
        private byte[] handshakeTranscriptThroughClientFinished;
        private bool transcriptConsistencyVerified;
        private bool clientFinishedVerified;
        private string clientFinishedSummary;

        [PropertyInfo(Direction.InputData,
            "Client Handshake Traffic Secret",
            "client_handshake_traffic_secret_0 from TLS13KeySchedule",
            true)]
        public byte[] ClientHandshakeTrafficSecret
        {
            get { return clientHandshakeTrafficSecret; }
            set
            {
                clientHandshakeTrafficSecret = TLSBinary.CopyOrEmpty(value);
                OnPropertyChanged("ClientHandshakeTrafficSecret");
            }
        }

        [PropertyInfo(Direction.InputData,
            "Handshake Transcript Through Server Finished",
            "Exact serialized Handshake transcript through Server Finished",
            true)]
        public byte[] HandshakeTranscriptThroughServerFinished
        {
            get { return handshakeTranscriptThroughServerFinished; }
            set
            {
                handshakeTranscriptThroughServerFinished =
                    TLSBinary.CopyOrEmpty(value);
                OnPropertyChanged("HandshakeTranscriptThroughServerFinished");
            }
        }

        [PropertyInfo(Direction.InputData,
            "Transcript Hash After Server Finished",
            "Negotiated cipher-suite hash over exact Handshake transcript through Server Finished",
            true)]
        public byte[] TranscriptHashAfterServerFinished
        {
            get { return transcriptHashAfterServerFinished; }
            set
            {
                transcriptHashAfterServerFinished = TLSBinary.CopyOrEmpty(value);
                OnPropertyChanged("TranscriptHashAfterServerFinished");
            }
        }

        [PropertyInfo(Direction.OutputData,
            "Client Finished Bytes",
            "Exact serialized TLS 1.3 client Finished Handshake message",
            false)]
        public byte[] ClientFinishedBytes
        {
            get { return clientFinishedBytes; }
            private set
            {
                clientFinishedBytes = TLSBinary.CopyOrEmpty(value);
                OnPropertyChanged("ClientFinishedBytes");
            }
        }

        [PropertyInfo(Direction.OutputData,
            "Client Finished VerifyData",
            "TLS 1.3 client Finished verify_data with negotiated hash length",
            false)]
        public byte[] ClientFinishedVerifyData
        {
            get { return clientFinishedVerifyData; }
            private set
            {
                clientFinishedVerifyData = TLSBinary.CopyOrEmpty(value);
                OnPropertyChanged("ClientFinishedVerifyData");
            }
        }

        [PropertyInfo(Direction.OutputData,
            "Client Finished Key",
            "Sensitive client Finished key with negotiated hash length derived from client_handshake_traffic_secret_0",
            false)]
        public byte[] ClientFinishedKey
        {
            get { return clientFinishedKey; }
            private set
            {
                clientFinishedKey = TLSBinary.CopyOrEmpty(value);
                OnPropertyChanged("ClientFinishedKey");
            }
        }

        [PropertyInfo(Direction.OutputData,
            "Transcript Hash After Client Finished",
            "Negotiated cipher-suite hash over exact Handshake transcript through Client Finished",
            false)]
        public byte[] TranscriptHashAfterClientFinished
        {
            get { return transcriptHashAfterClientFinished; }
            private set
            {
                transcriptHashAfterClientFinished =
                    TLSBinary.CopyOrEmpty(value);
                OnPropertyChanged("TranscriptHashAfterClientFinished");
            }
        }

        [PropertyInfo(Direction.OutputData,
            "Handshake Transcript Through Client Finished",
            "Exact serialized Handshake transcript through Client Finished",
            false)]
        public byte[] HandshakeTranscriptThroughClientFinished
        {
            get { return handshakeTranscriptThroughClientFinished; }
            private set
            {
                handshakeTranscriptThroughClientFinished =
                    TLSBinary.CopyOrEmpty(value);
                OnPropertyChanged("HandshakeTranscriptThroughClientFinished");
            }
        }

        [PropertyInfo(Direction.OutputData,
            "Transcript Consistency Verified",
            "True when supplied transcript hash matches transcript bytes through Server Finished",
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
            "Client Finished Verified",
            "True when client Finished verify_data passes the internal HMAC self-check",
            false)]
        public bool ClientFinishedVerified
        {
            get { return clientFinishedVerified; }
            private set
            {
                clientFinishedVerified = value;
                OnPropertyChanged("ClientFinishedVerified");
            }
        }

        [PropertyInfo(Direction.OutputData,
            "Client Finished Summary",
            "Educational summary of the TLS 1.3 client Finished calculation",
            false)]
        public string ClientFinishedSummary
        {
            get { return clientFinishedSummary; }
            private set
            {
                clientFinishedSummary = value ?? "";
                OnPropertyChanged("ClientFinishedSummary");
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
                TLS13ClientFinishedResult result =
                    TLS13ClientFinishedBuilder.Build(
                        clientHandshakeTrafficSecret,
                        handshakeTranscriptThroughServerFinished,
                        transcriptHashAfterServerFinished);

                ClientFinishedBytes = result.ClientFinishedBytes;
                ClientFinishedVerifyData = result.ClientFinishedVerifyData;
                ClientFinishedKey = result.ClientFinishedKey;
                TranscriptHashAfterClientFinished =
                    result.TranscriptHashAfterClientFinished;
                HandshakeTranscriptThroughClientFinished =
                    result.HandshakeTranscriptThroughClientFinished;
                TranscriptConsistencyVerified =
                    result.TranscriptConsistencyVerified;
                ClientFinishedVerified = result.ClientFinishedVerified;
                ClientFinishedSummary = result.ClientFinishedSummary;

                ProgressChanged(1, 1);
            }
            catch (Exception ex)
            {
                ResetOutputs();
                ClientFinishedSummary =
                    "TLS 1.3 Client Finished failed." +
                    Environment.NewLine +
                    "Error: " + ex.Message +
                    Environment.NewLine +
                    "No TLS Alert message is generated by this component.";
                GuiLogMessage(
                    "TLS 1.3 Client Finished failed: " + ex.Message,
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
            ClientFinishedBytes = new byte[0];
            ClientFinishedVerifyData = new byte[0];
            ClientFinishedKey = new byte[0];
            TranscriptHashAfterClientFinished = new byte[0];
            HandshakeTranscriptThroughClientFinished = new byte[0];
            TranscriptConsistencyVerified = false;
            ClientFinishedVerified = false;
            ClientFinishedSummary = "";
        }

        private bool HasRequiredInputs()
        {
            return clientHandshakeTrafficSecret != null &&
                clientHandshakeTrafficSecret.Length > 0 &&
                handshakeTranscriptThroughServerFinished != null &&
                handshakeTranscriptThroughServerFinished.Length > 0 &&
                transcriptHashAfterServerFinished != null &&
                transcriptHashAfterServerFinished.Length > 0;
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
