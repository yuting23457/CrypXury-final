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
using System;
using System.ComponentModel;
using System.Windows.Controls;

namespace CrypTool.Plugins.KerberosClient
{
    [Author("CrypXury", "CrypXury", "CrypXury", "https://cryptool.org")]
    [PluginInfo(
        "Kerberos Client",
        "Kerberos client authenticator generator",
        "KerberosClient/userdoc.xml",
        new[] { "KerberosClient/images/KerberosClient.png" }
    )]
    [ComponentCategory(ComponentCategory.Protocols)]

    public class KerberosClient : ICrypComponent
    {
        // ============================================================
        // REPLAY ATTACK SIMULATION
        // ============================================================

        private string previousAuthenticator = null;
        private string previousTimestamp = null;

        // ============================================================
        // SETTINGS
        // ============================================================

        private readonly KerberosClientSettings settings =
            new KerberosClientSettings();

        public ISettings Settings => settings;

        // ============================================================
        // INPUTS
        // ============================================================

        private string tgtPlaintext;

        [PropertyInfo(
            Direction.InputData,
            "TGT Plaintext",
            "Plaintext TGT from KerberosAS",
            true)]
        public string TGTPlaintext
        {
            get => tgtPlaintext;
            set => tgtPlaintext = value;
        }

        // ============================================================
        // OUTPUTS
        // ============================================================

        private string authenticator;
        private string username;
        private string timestamp;
        private string sessionKey;
        private string status;

        [PropertyInfo(
            Direction.OutputData,
            "Authenticator",
            "Generated Kerberos authenticator",
            false)]
        public string Authenticator
        {
            get => authenticator;
            set
            {
                authenticator = value;
                OnPropertyChanged("Authenticator");
            }
        }

        [PropertyInfo(
            Direction.OutputData,
            "Username",
            "Parsed username",
            false)]
        public string Username
        {
            get => username;
            set
            {
                username = value;
                OnPropertyChanged("Username");
            }
        }

        [PropertyInfo(
            Direction.OutputData,
            "Timestamp",
            "Parsed timestamp",
            false)]
        public string Timestamp
        {
            get => timestamp;
            set
            {
                timestamp = value;
                OnPropertyChanged("Timestamp");
            }
        }

        [PropertyInfo(
            Direction.OutputData,
            "Session Key",
            "Parsed session key",
            false)]
        public string SessionKey
        {
            get => sessionKey;
            set
            {
                sessionKey = value;
                OnPropertyChanged("SessionKey");
            }
        }

        [PropertyInfo(
            Direction.OutputData,
            "Status",
            "Client status",
            false)]
        public string Status
        {
            get => status;
            set
            {
                status = value;
                OnPropertyChanged("Status");
            }
        }

        // ============================================================
        // EXECUTE
        // ============================================================

        public void Execute()
        {
            ProgressChanged(0, 100);

            try
            {
                // ====================================================
                // CHECK INPUT
                // ====================================================

                if (string.IsNullOrWhiteSpace(TGTPlaintext))
                {
                    Status = "Missing TGT";

                    GuiLogMessage(
                        "TGT plaintext missing.",
                        NotificationLevel.Error);

                    return;
                }

                ProgressChanged(20, 100);

                // ====================================================
                // PARSE TGT
                // ====================================================

                /*
                 * Format:
                 * username|service|timestamp|sessionkey
                 */

                string[] parts =
                    TGTPlaintext.Split('|');

                if (parts.Length < 4)
                {
                    Status = "Invalid TGT Format";

                    GuiLogMessage(
                        "Invalid TGT format.",
                        NotificationLevel.Error);

                    return;
                }

                Username = parts[0];

                string service = parts[1];

                string tgtTimestamp = parts[2];

                SessionKey = parts[3];

                GuiLogMessage(
                    "TGT parsed successfully.",
                    NotificationLevel.Info);

                ProgressChanged(50, 100);

                // ====================================================
                // GENERATE / REPLAY AUTHENTICATOR
                // ====================================================

                /*
                 * Kerberos Authenticator Format:
                 * username|timestamp
                 */

                if (settings.ReplayPreviousAuthenticator &&
                    !string.IsNullOrWhiteSpace(previousAuthenticator))
                {
                    // ====================================================
                    // REPLAY ATTACK
                    // ====================================================

                    Authenticator = previousAuthenticator;
                    Timestamp = previousTimestamp;

                    Status = "Replaying Previous Authenticator";

                    GuiLogMessage(
                        "Replay attack simulation: previous authenticator reused.",
                        NotificationLevel.Warning);
                }
                else
                {
                    // ====================================================
                    // NORMAL AUTHENTICATOR GENERATION
                    // ====================================================

                    DateTime authenticatorTime =
                        DateTime.UtcNow.AddSeconds(
                            settings.AuthenticatorTimeOffset);

                    Timestamp =
                        authenticatorTime.ToString("yyyyMMddHHmmss");

                    Authenticator =
                        $"{Username}|{Timestamp}";

                    // Save this authenticator for a possible replay attack
                    previousAuthenticator = Authenticator;
                    previousTimestamp = Timestamp;

                    GuiLogMessage(
                        "Authenticator generated.",
                        NotificationLevel.Info);
                }

                ProgressChanged(80, 100);

                // ====================================================
                // FINISH
                // ====================================================

                Status = "Kerberos Client Success";

                GuiLogMessage(
                    "Kerberos client execution complete.",
                    NotificationLevel.Info);

                ProgressChanged(100, 100);
            }
            catch (Exception ex)
            {
                Status = "Execution Error";

                GuiLogMessage(
                    ex.Message,
                    NotificationLevel.Error);
            }
        }

        // ============================================================
        // EVENTS
        // ============================================================

        public event StatusChangedEventHandler
            OnPluginStatusChanged;

        public event GuiLogNotificationEventHandler
            OnGuiLogNotificationOccured;

        public event PluginProgressChangedEventHandler
            OnPluginProgressChanged;

        public event PropertyChangedEventHandler
            PropertyChanged;

        // ============================================================
        // GUI LOG
        // ============================================================

        private void GuiLogMessage(
            string message,
            NotificationLevel level)
        {
            EventsHelper.GuiLogMessage(
                OnGuiLogNotificationOccured,
                this,
                new GuiLogEventArgs(
                    message,
                    this,
                    level));
        }

        // ============================================================
        // PROGRESS
        // ============================================================

        private void ProgressChanged(
            double value,
            double max)
        {
            EventsHelper.ProgressChanged(
                OnPluginProgressChanged,
                this,
                new PluginProgressEventArgs(
                    value,
                    max));
        }

        // ============================================================
        // PROPERTY CHANGED
        // ============================================================

        private void OnPropertyChanged(string name)
        {
            PropertyChanged?.Invoke(
                this,
                new PropertyChangedEventArgs(name));
        }

        // ============================================================
        // REQUIRED
        // ============================================================

        public UserControl Presentation => null;

        public void Initialize()
        {

        }

        public void Dispose()
        {

        }

        public void Stop()
        {

        }

        public void PreExecution()
        {

        }

        public void PostExecution()
        {

        }
    }
}