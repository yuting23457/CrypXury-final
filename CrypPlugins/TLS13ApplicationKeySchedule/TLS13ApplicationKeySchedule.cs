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

namespace CrypTool.Plugins.TLS13ApplicationKeySchedule
{
    [PluginInfo(
        "TLS 1.3 Standard Application Key Schedule",
        "Derive TLS 1.3 application traffic secrets, exporter master secret, and application keying material",
        "TLS13ApplicationKeySchedule/userdoc.xml",
        new[] { "CrypWin/images/default.png" })]
    [ComponentCategory(ComponentCategory.Protocols)]
    public class TLS13ApplicationKeySchedule : ICrypComponent
    {
        private byte[] handshakeSecret;
        private byte[] handshakeTranscriptThroughServerFinished;
        private byte[] transcriptHashAfterServerFinished;
        private byte[] secondDerivedSecret;
        private byte[] masterSecret;
        private byte[] clientApplicationTrafficSecret;
        private byte[] serverApplicationTrafficSecret;
        private byte[] exporterMasterSecret;
        private byte[] clientApplicationKey;
        private byte[] clientApplicationIV;
        private byte[] serverApplicationKey;
        private byte[] serverApplicationIV;
        private bool transcriptConsistencyVerified;
        private bool applicationKeyScheduleVerified;
        private string applicationKeyScheduleSummary;

        [PropertyInfo(Direction.InputData,
            "Handshake Secret",
            "TLS 1.3 Handshake Secret from TLS13KeySchedule",
            true)]
        public byte[] HandshakeSecret
        {
            get { return handshakeSecret; }
            set
            {
                handshakeSecret = TLSBinary.CopyOrEmpty(value);
                OnPropertyChanged("HandshakeSecret");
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
            "Second Derived Secret",
            "TLS 1.3 derived secret between Handshake Secret and Master Secret",
            false)]
        public byte[] SecondDerivedSecret
        {
            get { return secondDerivedSecret; }
            private set
            {
                secondDerivedSecret = TLSBinary.CopyOrEmpty(value);
                OnPropertyChanged("SecondDerivedSecret");
            }
        }

        [PropertyInfo(Direction.OutputData,
            "Master Secret",
            "TLS 1.3 Master Secret",
            false)]
        public byte[] MasterSecret
        {
            get { return masterSecret; }
            private set
            {
                masterSecret = TLSBinary.CopyOrEmpty(value);
                OnPropertyChanged("MasterSecret");
            }
        }

        [PropertyInfo(Direction.OutputData,
            "Client Application Traffic Secret",
            "client_application_traffic_secret_0",
            false)]
        public byte[] ClientApplicationTrafficSecret
        {
            get { return clientApplicationTrafficSecret; }
            private set
            {
                clientApplicationTrafficSecret = TLSBinary.CopyOrEmpty(value);
                OnPropertyChanged("ClientApplicationTrafficSecret");
            }
        }

        [PropertyInfo(Direction.OutputData,
            "Server Application Traffic Secret",
            "server_application_traffic_secret_0",
            false)]
        public byte[] ServerApplicationTrafficSecret
        {
            get { return serverApplicationTrafficSecret; }
            private set
            {
                serverApplicationTrafficSecret = TLSBinary.CopyOrEmpty(value);
                OnPropertyChanged("ServerApplicationTrafficSecret");
            }
        }

        [PropertyInfo(Direction.OutputData,
            "Exporter Master Secret",
            "TLS 1.3 exporter_master_secret",
            false)]
        public byte[] ExporterMasterSecret
        {
            get { return exporterMasterSecret; }
            private set
            {
                exporterMasterSecret = TLSBinary.CopyOrEmpty(value);
                OnPropertyChanged("ExporterMasterSecret");
            }
        }

        [PropertyInfo(Direction.OutputData,
            "Client Application Key",
            "Negotiated AES-GCM client application write key, provisional future Record integration output",
            false)]
        public byte[] ClientApplicationKey
        {
            get { return clientApplicationKey; }
            private set
            {
                clientApplicationKey = TLSBinary.CopyOrEmpty(value);
                OnPropertyChanged("ClientApplicationKey");
            }
        }

        [PropertyInfo(Direction.OutputData,
            "Client Application IV",
            "Client application IV, provisional future Record integration output",
            false)]
        public byte[] ClientApplicationIV
        {
            get { return clientApplicationIV; }
            private set
            {
                clientApplicationIV = TLSBinary.CopyOrEmpty(value);
                OnPropertyChanged("ClientApplicationIV");
            }
        }

        [PropertyInfo(Direction.OutputData,
            "Server Application Key",
            "Negotiated AES-GCM server application write key, provisional future Record integration output",
            false)]
        public byte[] ServerApplicationKey
        {
            get { return serverApplicationKey; }
            private set
            {
                serverApplicationKey = TLSBinary.CopyOrEmpty(value);
                OnPropertyChanged("ServerApplicationKey");
            }
        }

        [PropertyInfo(Direction.OutputData,
            "Server Application IV",
            "Server application IV, provisional future Record integration output",
            false)]
        public byte[] ServerApplicationIV
        {
            get { return serverApplicationIV; }
            private set
            {
                serverApplicationIV = TLSBinary.CopyOrEmpty(value);
                OnPropertyChanged("ServerApplicationIV");
            }
        }

        [PropertyInfo(Direction.OutputData,
            "Transcript Consistency Verified",
            "True when supplied transcript hash matches reconstructed transcript bytes",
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
            "Application Key Schedule Verified",
            "True when all TLS 1.3 application key schedule self-checks succeed",
            false)]
        public bool ApplicationKeyScheduleVerified
        {
            get { return applicationKeyScheduleVerified; }
            private set
            {
                applicationKeyScheduleVerified = value;
                OnPropertyChanged("ApplicationKeyScheduleVerified");
            }
        }

        [PropertyInfo(Direction.OutputData,
            "Application Key Schedule Summary",
            "Educational summary of the TLS 1.3 application key schedule",
            false)]
        public string ApplicationKeyScheduleSummary
        {
            get { return applicationKeyScheduleSummary; }
            private set
            {
                applicationKeyScheduleSummary = value ?? "";
                OnPropertyChanged("ApplicationKeyScheduleSummary");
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
                TLS13ApplicationKeyScheduleResult result =
                    TLS13ApplicationKeyScheduleBuilder.Build(
                        handshakeSecret,
                        handshakeTranscriptThroughServerFinished,
                        transcriptHashAfterServerFinished);

                SecondDerivedSecret = result.SecondDerivedSecret;
                MasterSecret = result.MasterSecret;
                ClientApplicationTrafficSecret =
                    result.ClientApplicationTrafficSecret;
                ServerApplicationTrafficSecret =
                    result.ServerApplicationTrafficSecret;
                ExporterMasterSecret = result.ExporterMasterSecret;
                ClientApplicationKey = result.ClientApplicationKey;
                ClientApplicationIV = result.ClientApplicationIV;
                ServerApplicationKey = result.ServerApplicationKey;
                ServerApplicationIV = result.ServerApplicationIV;
                TranscriptConsistencyVerified =
                    result.TranscriptConsistencyVerified;
                ApplicationKeyScheduleVerified =
                    result.ApplicationKeyScheduleVerified;
                ApplicationKeyScheduleSummary =
                    result.ApplicationKeyScheduleSummary;

                ProgressChanged(1, 1);
            }
            catch (Exception ex)
            {
                ResetOutputs();
                ApplicationKeyScheduleSummary =
                    "TLS 1.3 Application Key Schedule failed." +
                    Environment.NewLine +
                    "Error: " + ex.Message +
                    Environment.NewLine +
                    "No TLS Alert message is generated by this component.";
                GuiLogMessage(
                    "TLS 1.3 Application Key Schedule failed: " + ex.Message,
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
            SecondDerivedSecret = new byte[0];
            MasterSecret = new byte[0];
            ClientApplicationTrafficSecret = new byte[0];
            ServerApplicationTrafficSecret = new byte[0];
            ExporterMasterSecret = new byte[0];
            ClientApplicationKey = new byte[0];
            ClientApplicationIV = new byte[0];
            ServerApplicationKey = new byte[0];
            ServerApplicationIV = new byte[0];
            TranscriptConsistencyVerified = false;
            ApplicationKeyScheduleVerified = false;
            ApplicationKeyScheduleSummary = "";
        }

        private bool HasRequiredInputs()
        {
            return handshakeSecret != null &&
                handshakeSecret.Length > 0 &&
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
