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

namespace CrypTool.Plugins.KerberosTGS
{
    public class KerberosTGSSettings : ISettings
    {
        // ============================================================
        // INTERNAL VARIABLES
        // ============================================================

        private string masterKey =
            "CrypXuryKerberosMasterKey";

        private int ticketLifetime = 300;

        private int authenticatorTimeWindow = 300;

        private int simulatedTimeOffset = 0;

        private bool enableReplayProtection = true;

        private bool enableLogging = true;

        private EncryptionMode encryptionAlgorithm =
            EncryptionMode.AES;

        // ============================================================
        // MASTER KEY
        // ============================================================

        [TaskPane(
            "Master Key",
            "Kerberos TGS master encryption key",
            null,
            0,
            false,
            ControlType.TextBox)]
        public string MasterKey
        {
            get => masterKey;
            set
            {
                masterKey = value;
                OnPropertyChanged("MasterKey");
            }
        }

        // ============================================================
        // TICKET LIFETIME
        // ============================================================

        [TaskPane(
            "Ticket Lifetime (seconds)",
            "Lifetime of service tickets",
            null,
            1,
            false,
            ControlType.NumericUpDown,
            ValidationType.RangeInteger,
            60,
            86400)]
        public int TicketLifetime
        {
            get => ticketLifetime;
            set
            {
                ticketLifetime = value;
                OnPropertyChanged("TicketLifetime");
            }
        }

        // ============================================================
        // AUTHENTICATOR TIME WINDOW
        // ============================================================

        [TaskPane(
            "Authenticator Time Window (seconds)",
            "Maximum allowed time difference for authenticator timestamps",
            null,
            2,
            false,
            ControlType.NumericUpDown,
            ValidationType.RangeInteger,
            1,
            3600)]
        public int AuthenticatorTimeWindow
        {
            get => authenticatorTimeWindow;
            set
            {
                authenticatorTimeWindow = value;
                OnPropertyChanged("AuthenticatorTimeWindow");
            }
        }

        // ============================================================
        // SIMULATED TIME OFFSET
        // ============================================================

        [TaskPane(
            "Simulated Time Offset (seconds)",
            "Simulates the passage of time for ticket expiration testing",
            null,
            3,
            false,
            ControlType.NumericUpDown,
            ValidationType.RangeInteger,
            1,
            86400)]
        public int SimulatedTimeOffset
        {
            get => simulatedTimeOffset;
            set
            {
                simulatedTimeOffset = value;
                OnPropertyChanged("SimulatedTimeOffset");
            }
        }

        // ============================================================
        // REPLAY PROTECTION
        // ============================================================

        [TaskPane(
            "Enable Replay Protection",
            "Enable replay attack protection",
            null,
            4,
            false,
            ControlType.CheckBox)]
        public bool EnableReplayProtection
        {
            get => enableReplayProtection;
            set
            {
                enableReplayProtection = value;
                OnPropertyChanged("EnableReplayProtection");
            }
        }

        // ============================================================
        // ENABLE LOGGING
        // ============================================================

        [TaskPane(
            "Enable Logging",
            "Enable execution logging",
            null,
            5,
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
        // ENCRYPTION ALGORITHM
        // ============================================================

        [TaskPane(
            "Encryption Algorithm",
            "Select Kerberos encryption algorithm",
            null,
            6,
            false,
            ControlType.ComboBox,
            new string[]
            {
                "AES",
                "RC4"
            })]
        public EncryptionMode EncryptionAlgorithm
        {
            get => encryptionAlgorithm;
            set
            {
                encryptionAlgorithm = value;
                OnPropertyChanged("EncryptionAlgorithm");
            }
        }

        // ============================================================
        // ENUM
        // ============================================================

        public enum EncryptionMode
        {
            AES,
            RC4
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