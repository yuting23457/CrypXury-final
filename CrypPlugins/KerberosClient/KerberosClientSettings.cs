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
using System.ComponentModel;

namespace CrypTool.Plugins.KerberosClient
{
    public class KerberosClientSettings : ISettings
    {
        // ============================================================
        // INTERNAL VARIABLES
        // ============================================================

        private bool enableLogging = true;

        private bool autoGenerateAuthenticator = true;

        private bool includeTimestamp = true;

        private int authenticatorTimeOffset = 0;

        private bool replayPreviousAuthenticator = false;

        // ============================================================
        // ENABLE LOGGING
        // ============================================================

        [TaskPane(
            "Enable Logging",
            "Enable Kerberos client execution logging",
            null,
            0,
            false,
            ControlType.CheckBox)]
        public bool EnableLogging
        {
            get => enableLogging;
            set
            {
                enableLogging = value;
                OnPropertyChanged("EnableLogging");
            }
        }

        // ============================================================
        // AUTO GENERATE AUTHENTICATOR
        // ============================================================

        [TaskPane(
            "Auto Generate Authenticator",
            "Automatically generate Kerberos authenticator",
            null,
            1,
            false,
            ControlType.CheckBox)]
        public bool AutoGenerateAuthenticator
        {
            get => autoGenerateAuthenticator;
            set
            {
                autoGenerateAuthenticator = value;
                OnPropertyChanged("AutoGenerateAuthenticator");
            }
        }

        // ============================================================
        // INCLUDE TIMESTAMP
        // ============================================================

        [TaskPane(
            "Include Timestamp",
            "Include timestamp in authenticator",
            null,
            2,
            false,
            ControlType.CheckBox)]
        public bool IncludeTimestamp
        {
            get => includeTimestamp;
            set
            {
                includeTimestamp = value;
                OnPropertyChanged("IncludeTimestamp");
            }
        }

        // ============================================================
        // AUTHENTICATOR TIME OFFSET
        // ============================================================

        [TaskPane(
            "Authenticator Time Offset",
            "Simulated time offset in seconds for testing authenticator expiration",
            null,
            3,
            false,
            ControlType.NumericUpDown,
            ValidationType.RangeInteger,
            -3600,
            3600)]
        public int AuthenticatorTimeOffset
        {
            get => authenticatorTimeOffset;
            set
            {
                authenticatorTimeOffset = value;
                OnPropertyChanged("AuthenticatorTimeOffset");
            }
        }

        // ============================================================
        // REPLAY PREVIOUS AUTHENTICATOR
        // ============================================================

        [TaskPane(
            "Replay Previous Authenticator",
            "Reuse the previous authenticator to simulate a replay attack",
            null,
            4,
            false,
            ControlType.CheckBox)]
        public bool ReplayPreviousAuthenticator
        {
            get => replayPreviousAuthenticator;
            set
            {
                replayPreviousAuthenticator = value;
                OnPropertyChanged("ReplayPreviousAuthenticator");
            }
        }

        // ============================================================
        // EVENTS
        // ============================================================

        public event PropertyChangedEventHandler
            PropertyChanged;

        private void OnPropertyChanged(string name)
        {
            PropertyChanged?.Invoke(
                this,
                new PropertyChangedEventArgs(name));
        }

        // ============================================================
        // REQUIRED
        // ============================================================

        public void Initialize()
        {

        }
    }
}