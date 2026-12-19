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

namespace CrypTool.Plugins.KerberosAS
{
    public class KerberosASSettings : ISettings
    {
        // ============================================================
        // INTERNAL VARIABLES
        // ============================================================

        private string validUsername = "alice";

        private string validPassword = "123456";

        private string masterKey =
            "CrypXuryKerberosMasterKey";

        // ============================================================
        // TICKET LIFETIME
        // ============================================================

        private int ticketLifetime = 300;

        // ============================================================
        // LOGGING
        // ============================================================

        private bool enableLogging = true;

        // ============================================================
        // ENCRYPTION MODE
        // ============================================================

        private EncryptionMode encryptionAlgorithm =
            EncryptionMode.AES;

        // ============================================================
        // VALID USERNAME
        // ============================================================

        [TaskPane(
            "Valid Username",
            "Expected login username",
            null,
            0,
            false,
            ControlType.TextBox)]

        public string ValidUsername
        {
            get => validUsername;

            set
            {
                validUsername = value;

                OnPropertyChanged(
                    nameof(ValidUsername));
            }
        }

        // ============================================================
        // VALID PASSWORD
        // ============================================================

        [TaskPane(
            "Valid Password",
            "Expected login password",
            null,
            1,
            false,
            ControlType.TextBox)]

        public string ValidPassword
        {
            get => validPassword;

            set
            {
                validPassword = value;

                OnPropertyChanged(
                    nameof(ValidPassword));
            }
        }

        // ============================================================
        // MASTER KEY
        // ============================================================

        [TaskPane(
            "Master Key",
            "Kerberos AS encryption key",
            null,
            2,
            false,
            ControlType.TextBox)]

        public string MasterKey
        {
            get => masterKey;

            set
            {
                masterKey = value;

                OnPropertyChanged(
                    nameof(MasterKey));
            }
        }

        // ============================================================
        // TICKET LIFETIME
        // ============================================================

        [TaskPane(
            "Ticket Lifetime (seconds)",
            "Lifetime of generated tickets",
            null,
            3,
            false,
            ControlType.NumericUpDown,
            ValidationType.RangeInteger,
            1,
            86400)]

        public int TicketLifetime
        {
            get => ticketLifetime;

            set
            {
                ticketLifetime = value;

                OnPropertyChanged(
                    nameof(TicketLifetime));
            }
        }

        // ============================================================
        // ENABLE LOGGING
        // ============================================================

        [TaskPane(
            "Enable Logging",
            "Enable execution logs",
            null,
            4,
            false,
            ControlType.CheckBox)]

        public bool EnableLogging
        {
            get => enableLogging;

            set
            {
                enableLogging = value;

                OnPropertyChanged(
                    nameof(EnableLogging));
            }
        }

        // ============================================================
        // ENCRYPTION MODE
        // ============================================================

        [TaskPane(
            "Encryption Algorithm",
            "Select Kerberos encryption algorithm",
            null,
            5,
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

                OnPropertyChanged(
                    nameof(EncryptionAlgorithm));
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

        // ============================================================
        // PROPERTY CHANGED
        // ============================================================

        private void OnPropertyChanged(
            string name)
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