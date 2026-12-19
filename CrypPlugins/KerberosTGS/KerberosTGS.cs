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
using System.Collections.Generic;
using System.ComponentModel;
using System.Security.Cryptography;
using System.Text;
using System.Windows.Controls;


namespace CrypTool.Plugins.KerberosTGS
{
    [Author("CrypXury", "CrypXury", "CrypXury", "https://cryptool.org")]
    [PluginInfo(
        "Kerberos Ticket Granting Server",
        "Kerberos TGS simulation component",
        "KerberosTGS/userdoc.xml",
        new[] { "KerberosTGS/images/KerberrosTGS.png" }
    )]
    [ComponentCategory(ComponentCategory.Protocols)]

    public class KerberosTGS : ICrypComponent
    {

        // ============================================================
        // REPLAY PROTECTION
        // ============================================================

        // Stores authenticators that have already been accepted.
        // The same authenticator cannot be used twice.
        private readonly HashSet<string> usedAuthenticators =
            new HashSet<string>();

        // ============================================================
        // SETTINGS
        // ============================================================

        private readonly KerberosTGSSettings settings =
            new KerberosTGSSettings();

        public ISettings Settings => settings;

        // ============================================================
        // INPUTS
        // ============================================================

        private string encryptedTGT;
        private string authenticator;
        private string requestedService;

        [PropertyInfo(
            Direction.InputData,
            "Encrypted TGT",
            "Encrypted ticket granting ticket",
            true)]
        public string EncryptedTGT
        {
            get => encryptedTGT;
            set => encryptedTGT = value;
        }

        [PropertyInfo(
            Direction.InputData,
            "Authenticator",
            "Client authenticator",
            true)]
        public string Authenticator
        {
            get => authenticator;
            set => authenticator = value;
        }

        [PropertyInfo(
            Direction.InputData,
            "Requested Service",
            "Requested service name",
            true)]
        public string RequestedService
        {
            get => requestedService;
            set => requestedService = value;
        }

        // ============================================================
        // OUTPUTS
        // ============================================================

        private string decryptedTGT;
        private string serviceTicket;
        private string serviceSessionKey;
        private string status;

        [PropertyInfo(
            Direction.OutputData,
            "Decrypted TGT",
            "Decrypted TGT content",
            false)]
        public string DecryptedTGT
        {
            get => decryptedTGT;
            set
            {
                decryptedTGT = value;
                OnPropertyChanged("DecryptedTGT");
            }
        }

        [PropertyInfo(
            Direction.OutputData,
            "Service Ticket",
            "Generated service ticket",
            false)]
        public string ServiceTicket
        {
            get => serviceTicket;
            set
            {
                serviceTicket = value;
                OnPropertyChanged("ServiceTicket");
            }
        }

        [PropertyInfo(
            Direction.OutputData,
            "Service Session Key",
            "Generated service session key",
            false)]
        public string ServiceSessionKey
        {
            get => serviceSessionKey;
            set
            {
                serviceSessionKey = value;
                OnPropertyChanged("ServiceSessionKey");
            }
        }

        [PropertyInfo(
            Direction.OutputData,
            "Status",
            "TGS status",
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

                if (string.IsNullOrWhiteSpace(EncryptedTGT) ||
                    string.IsNullOrWhiteSpace(Authenticator) ||
                    string.IsNullOrWhiteSpace(RequestedService))
                {
                    Status = "Missing Input";

                    GuiLogMessage(
                        "Missing required input.",
                        NotificationLevel.Error);

                    return;
                }

                ProgressChanged(10, 100);

                // ====================================================
                // DECRYPT TGT
                // ====================================================

                string tgt;

                if (settings.EncryptionAlgorithm ==
                    KerberosTGSSettings.EncryptionMode.AES)
                {
                    tgt = DecryptAES(
                        EncryptedTGT,
                        settings.MasterKey);
                }
                else
                {
                    tgt = DecryptRC4(
                        EncryptedTGT,
                        settings.MasterKey);
                }

                DecryptedTGT = tgt;

                GuiLogMessage(
                    "TGT decrypted successfully.",
                    NotificationLevel.Info);

                ProgressChanged(30, 100);

                // ====================================================
                // PARSE TGT
                // ====================================================

                string[] parts =
                    tgt
                    .Replace("\r", "")
                    .Replace("\n", "")
                    .Split('|');

                if (parts.Length < 6)
                {
                    Status = "Invalid TGT Format";

                    GuiLogMessage(
                        "TGT format invalid.",
                        NotificationLevel.Error);

                    return;
                }

                string username = parts[0];
                string originalService = parts[1];
                string timestamp = parts[2];
                string sessionKey = parts[3];

                // TGT expiration information
                string tgtIssueTimeString = parts[4];
                string tgtLifetimeString = parts[5];

                ProgressChanged(45, 100);

                // ====================================================
                // VALIDATE TGT LIFETIME
                // ====================================================

                DateTime tgtIssueTime;
                int tgtLifetime;

                bool issueTimeValid =
                    DateTime.TryParse(
                        tgtIssueTimeString,
                        System.Globalization.CultureInfo.InvariantCulture,
                        System.Globalization.DateTimeStyles.RoundtripKind,
                        out tgtIssueTime);

                bool lifetimeValid =
                    int.TryParse(
                        tgtLifetimeString,
                        out tgtLifetime);

                if (!issueTimeValid || !lifetimeValid)
                {
                    Status = "Invalid TGT Lifetime";

                    GuiLogMessage(
                        "TGT issue time or lifetime format invalid.",
                        NotificationLevel.Error);

                    return;
                }

                DateTime currentTgsTime =
                     DateTime.UtcNow.AddSeconds(settings.SimulatedTimeOffset);


                double tgtAge =
                    (currentTgsTime - tgtIssueTime.ToUniversalTime())
                    .TotalSeconds;

                if (tgtAge > tgtLifetime)
                {
                    Status = "TGT Expired";

                    GuiLogMessage(
                        $"TGT expired. Age: {tgtAge:F0} seconds, Lifetime: {tgtLifetime} seconds.",
                        NotificationLevel.Error);

                    return;
                }

                GuiLogMessage(
                    $"TGT valid. Age: {tgtAge:F0} seconds, Lifetime: {tgtLifetime} seconds.",
                    NotificationLevel.Info);

                // ====================================================
                // VALIDATE AUTHENTICATOR
                // ====================================================

                /*
                 * Expected Format:
                 * username|timestamp
                 */

                // ====================================================
                // VALIDATE AUTHENTICATOR
                // ====================================================

                /*
                 * Authenticator Format:
                 * username|timestamp
                 *
                 * The timestamp is generated by the client,
                 * so it does not need to be equal to the TGT timestamp.
                 */

                string[] authParts =
                    Authenticator
                    .Replace("\r", "")
                    .Replace("\n", "")
                    .Split('|');

                if (authParts.Length < 2)
                {
                    Status = "Invalid Authenticator Format";

                    GuiLogMessage(
                        "Authenticator format invalid.",
                        NotificationLevel.Error);

                    return;
                }

                string authenticatorUsername =
                    authParts[0];

                string authenticatorTimestamp =
                    authParts[1];

                // Verify username
                if (authenticatorUsername != username)
                {
                    Status = "Authenticator Failed";

                    GuiLogMessage(
                        "Authenticator username validation failed.",
                        NotificationLevel.Error);

                    return;
                }

                // ====================================================
                // VALIDATE AUTHENTICATOR TIMESTAMP
                // ====================================================

                DateTime authTime;

                bool timestampValid =
                    DateTime.TryParseExact(
                        authenticatorTimestamp,
                        "yyyyMMddHHmmss",
                        System.Globalization.CultureInfo.InvariantCulture,
                        System.Globalization.DateTimeStyles.AssumeUniversal |
                        System.Globalization.DateTimeStyles.AdjustToUniversal,
                        out authTime);

                if (!timestampValid)
                {
                    Status = "Invalid Authenticator Timestamp";

                    GuiLogMessage(
                        "Authenticator timestamp format invalid.",
                        NotificationLevel.Error);

                    return;
                }

                // Current TGS time
                DateTime currentTime = DateTime.UtcNow;

                // Difference between current time and authenticator time
                double timeDifference =
                    Math.Abs((currentTime - authTime).TotalSeconds);

                // Get allowed authenticator time window from settings
                double allowedTimeWindow =
                    settings.AuthenticatorTimeWindow;

                if (timeDifference > allowedTimeWindow)
                {
                    Status = "Authenticator Timestamp Expired";

                    GuiLogMessage(
                        $"Authenticator timestamp expired. Time difference: {timeDifference:F0} seconds.",
                        NotificationLevel.Error);

                    return;
                }

                GuiLogMessage(
                    $"Authenticator timestamp valid. Time difference: {timeDifference:F0} seconds.",
                    NotificationLevel.Info);

                GuiLogMessage(
                    $"Authenticator verified. Timestamp: {authenticatorTimestamp}",
                    NotificationLevel.Info);

                ProgressChanged(60, 100);

                // ====================================================
                // REPLAY ATTACK DETECTION
                // ====================================================

                string replayKey = Authenticator;

                if (settings.EnableReplayProtection)
                {
                    // Replay Protection is enabled
                    if (usedAuthenticators.Contains(replayKey))
                    {
                        Status = "Replay Attack Detected";

                        GuiLogMessage(
                            "Replay attack detected: this authenticator has already been used.",
                            NotificationLevel.Error);

                        return;
                    }

                    usedAuthenticators.Add(replayKey);

                    GuiLogMessage(
                        "Replay check passed: authenticator has not been used before.",
                        NotificationLevel.Info);
                }
                else
                {
                    // Replay Protection is disabled
                    GuiLogMessage(
                        "Replay protection disabled. Authenticator replay check skipped.",
                        NotificationLevel.Warning);
                }

                // ====================================================
                // GENERATE SERVICE SESSION KEY
                // ====================================================

                ServiceSessionKey =
                    GenerateSessionKey();

                ProgressChanged(75, 100);

                // ====================================================
                // GENERATE SERVICE TICKET
                // ====================================================

                /*
                * Format:
                * username|
                * requestedservice|
                * timestamp|
                * servicekey|
                * issuetime|
                * lifetime
                */

                DateTime issueTime =
                    DateTime.UtcNow;

                int lifetime =
                    settings.TicketLifetime;

                string plainServiceTicket =
                    $"{username}|" +
                    $"{RequestedService}|" +
                    $"{DateTime.UtcNow:yyyyMMddHHmmss}|" +
                    $"{ServiceSessionKey}|" +
                    $"{issueTime.ToString("O")}|" +
                    $"{lifetime}";

                if (settings.EncryptionAlgorithm ==
                    KerberosTGSSettings.EncryptionMode.AES)
                {
                    ServiceTicket =
                        EncryptAES(
                            plainServiceTicket,
                            settings.MasterKey);
                }
                else
                {
                    ServiceTicket =
                        EncryptRC4(
                            plainServiceTicket,
                            settings.MasterKey);
                }

                GuiLogMessage(
                    "Service ticket generated.",
                    NotificationLevel.Info);

                ProgressChanged(90, 100);

                // ====================================================
                // FINISH
                // ====================================================

                Status = "TGS Success";

                GuiLogMessage(
                    "Kerberos TGS execution complete.",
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
        // SESSION KEY
        // ============================================================

        private string GenerateSessionKey()
        {
            byte[] key = new byte[16];

            using (RandomNumberGenerator rng =
                   RandomNumberGenerator.Create())
            {
                rng.GetBytes(key);
            }

            return Convert.ToBase64String(key);
        }

        // ============================================================
        // AES ENCRYPTION
        // ============================================================

        private string EncryptAES(string plainText, string keyString)
        {
            byte[] key =
                SHA256.Create().ComputeHash(
                    Encoding.UTF8.GetBytes(keyString));

            byte[] iv = new byte[16];

            using (Aes aes = Aes.Create())
            {
                aes.Key = key;
                aes.IV = iv;

                aes.Mode = CipherMode.CBC;
                aes.Padding = PaddingMode.PKCS7;

                ICryptoTransform encryptor =
                    aes.CreateEncryptor(aes.Key, aes.IV);

                byte[] plainBytes =
                    Encoding.UTF8.GetBytes(plainText);

                byte[] encrypted =
                    encryptor.TransformFinalBlock(
                        plainBytes,
                        0,
                        plainBytes.Length);

                return Convert.ToBase64String(encrypted);
            }
        }

        private string DecryptAES(string cipherText, string keyString)
        {
            byte[] key =
                SHA256.Create().ComputeHash(
                    Encoding.UTF8.GetBytes(keyString));

            byte[] iv = new byte[16];

            using (Aes aes = Aes.Create())
            {
                aes.Key = key;
                aes.IV = iv;

                aes.Mode = CipherMode.CBC;
                aes.Padding = PaddingMode.PKCS7;

                ICryptoTransform decryptor =
                    aes.CreateDecryptor(aes.Key, aes.IV);

                byte[] cipherBytes =
                    Convert.FromBase64String(cipherText);

                byte[] decrypted =
                    decryptor.TransformFinalBlock(
                        cipherBytes,
                        0,
                        cipherBytes.Length);

                return Encoding.UTF8.GetString(decrypted);
            }
        }

        // ============================================================
        // RC4 ENCRYPTION / DECRYPTION
        // ============================================================

        private string EncryptRC4(string plainText, string key)
        {
            byte[] data =
                Encoding.UTF8.GetBytes(plainText);

            byte[] encrypted =
                RC4(data, Encoding.UTF8.GetBytes(key));

            return Convert.ToBase64String(encrypted);
        }

        private string DecryptRC4(string cipherText, string key)
        {
            byte[] cipher =
                Convert.FromBase64String(cipherText);

            byte[] decrypted =
                RC4(cipher, Encoding.UTF8.GetBytes(key));

            return Encoding.UTF8.GetString(decrypted);
        }

        private byte[] RC4(byte[] data, byte[] key)
        {
            byte[] s = new byte[256];

            for (int i = 0; i < 256; i++)
                s[i] = (byte)i;

            int j = 0;

            for (int i = 0; i < 256; i++)
            {
                j = (j + s[i] + key[i % key.Length]) & 255;

                byte temp = s[i];
                s[i] = s[j];
                s[j] = temp;
            }

            byte[] result = new byte[data.Length];

            int iIndex = 0;
            j = 0;

            for (int x = 0; x < data.Length; x++)
            {
                iIndex = (iIndex + 1) & 255;
                j = (j + s[iIndex]) & 255;

                byte temp = s[iIndex];
                s[iIndex] = s[j];
                s[j] = temp;

                byte k =
                    s[(s[iIndex] + s[j]) & 255];

                result[x] =
                    (byte)(data[x] ^ k);
            }

            return result;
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