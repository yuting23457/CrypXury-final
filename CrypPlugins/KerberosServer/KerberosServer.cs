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

namespace CrypTool.Plugins.KerberosServer
{
    [Author("CrypXury", "CrypXury", "CrypXury", "https://cryptool.org")]
    [PluginInfo(
        "Kerberos Service Server",
        "Kerberos service authentication component",
        "KerberosServer/userdoc.xml",
        new[] { "KerberosServer/images/KerberosServer.png" }
    )]
    [ComponentCategory(ComponentCategory.Protocols)]

    public class KerberosServer : ICrypComponent
    {
        // ============================================================
        // SETTINGS
        // ============================================================

        private readonly KerberosServerSettings settings =
            new KerberosServerSettings();

        public ISettings Settings => settings;

        // ============================================================
        // REPLAY CACHE
        // ============================================================

        private static readonly HashSet<string>
            ReplayCache = new HashSet<string>();

        // ============================================================
        // INPUTS
        // ============================================================

        private string serviceTicket;
        private string authenticator;

        [PropertyInfo(
            Direction.InputData,
            "Service Ticket",
            "Encrypted Kerberos service ticket",
            true)]
        public string ServiceTicket
        {
            get => serviceTicket;
            set => serviceTicket = value;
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

        // ============================================================
        // OUTPUTS
        // ============================================================

        private string decryptedTicket;
        private string result;
        private string username;
        private string serviceName;
        private string sessionKey;

        [PropertyInfo(
            Direction.OutputData,
            "Decrypted Ticket",
            "Decrypted service ticket",
            false)]
        public string DecryptedTicket
        {
            get => decryptedTicket;
            set
            {
                decryptedTicket = value;
                OnPropertyChanged("DecryptedTicket");
            }
        }

        [PropertyInfo(
            Direction.OutputData,
            "Username",
            "Authenticated username",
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
            "Service Name",
            "Validated service name",
            false)]
        public string ServiceName
        {
            get => serviceName;
            set
            {
                serviceName = value;
                OnPropertyChanged("ServiceName");
            }
        }

        [PropertyInfo(
            Direction.OutputData,
            "Session Key",
            "Service session key",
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
            "Result",
            "Authentication result",
            false)]
        public string Result
        {
            get => result;
            set
            {
                result = value;
                OnPropertyChanged("Result");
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

                if (string.IsNullOrWhiteSpace(ServiceTicket) ||
                    string.IsNullOrWhiteSpace(Authenticator))
                {
                    Result = "Missing Input";

                    GuiLogMessage(
                        "ServiceTicket or Authenticator missing.",
                        NotificationLevel.Error);

                    return;
                }

                ProgressChanged(10, 100);

                // ====================================================
                // DECRYPT SERVICE TICKET
                // ====================================================

                string plainTicket;

                if (settings.EncryptionAlgorithm ==
                    KerberosServerSettings.EncryptionMode.AES)
                {
                    plainTicket =
                        DecryptAES(
                            ServiceTicket,
                            settings.MasterKey);
                }
                else
                {
                    plainTicket =
                        DecryptRC4(
                            ServiceTicket,
                            settings.MasterKey);
                }

                DecryptedTicket = plainTicket;

                GuiLogMessage(
                    "Service ticket decrypted.",
                    NotificationLevel.Info);

                ProgressChanged(25, 100);

                // ====================================================
                // PARSE TICKET
                // ====================================================

                /*
                 * username|
                 * service|
                 * timestamp|
                 * sessionkey|
                 * issuetime|
                 * lifetime
                 */

                string[] parts =
                    plainTicket
                    .Replace("\r", "")
                    .Replace("\n", "")
                    .Split('|');

                if (parts.Length < 6)
                {
                    Result = "Invalid Ticket Format";

                    GuiLogMessage(
                        "Ticket format invalid.",
                        NotificationLevel.Error);

                    return;
                }

                Username = parts[0];

                ServiceName = parts[1];

                string timestampString =
                    parts[2];

                SessionKey =
                    parts[3];

                DateTime issueTime =
                    DateTime.Parse(parts[4]);

                int lifetime =
                    int.Parse(parts[5]);

                ProgressChanged(40, 100);

                // ====================================================
                // VALIDATE SERVICE
                // ====================================================

                if (ServiceName != settings.ExpectedService)
                {
                    Result = "Invalid Service";

                    GuiLogMessage(
                        "Service validation failed.",
                        NotificationLevel.Error);

                    return;
                }

                GuiLogMessage(
                    "Service verified.",
                    NotificationLevel.Info);

                ProgressChanged(55, 100);

                // ====================================================
                // VALIDATE TIMESTAMP
                // ====================================================

                DateTime timestamp =
                    DateTime.ParseExact(
                        timestampString,
                        "yyyyMMddHHmmss",
                        null);

                DateTime expireTime =
                    issueTime.AddSeconds(lifetime);

                if (DateTime.UtcNow > expireTime)
                {
                    Result = "Ticket Expired";

                    GuiLogMessage(
                        $"Ticket expired at {expireTime:u}",
                        NotificationLevel.Error);

                    return;
                }

                GuiLogMessage(
                    $"Ticket valid until {expireTime:u}",
                    NotificationLevel.Info);

                GuiLogMessage(
                    "Timestamp validation success.",
                    NotificationLevel.Info);

                ProgressChanged(70, 100);

                

                // ====================================================
                // AUTHENTICATOR VALIDATION
                // ====================================================

                // Expected format: username|timestamp
                string[] authParts = Authenticator
                    .Replace("\r", "")
                    .Replace("\n", "")
                    .Split('|');

                if (authParts.Length != 2 || authParts[0] != Username)
                {
                    Result = "Authenticator Failed";

                    GuiLogMessage(
                        "Authenticator username or format invalid.",
                        NotificationLevel.Error);

                    return;
                }

                DateTime authenticatorTime;

                if (!DateTime.TryParseExact(
                        authParts[1],
                        "yyyyMMddHHmmss",
                        System.Globalization.CultureInfo.InvariantCulture,
                        System.Globalization.DateTimeStyles.AssumeUniversal | System.Globalization.DateTimeStyles.AdjustToUniversal,
                        out authenticatorTime))
                {
                    Result = "Invalid Authenticator Timestamp";

                    GuiLogMessage(
                        "Authenticator timestamp format invalid.",
                        NotificationLevel.Error);

                    return;
                }

                double timeDifference =
                    Math.Abs((DateTime.UtcNow - authenticatorTime).TotalSeconds);

                if (timeDifference > settings.AuthenticatorTimeWindow)
                {
                    Result = "Authenticator Timestamp Expired";

                    GuiLogMessage(
                        $"Authenticator timestamp expired. Difference: {timeDifference:F0} seconds.",
                        NotificationLevel.Error);

                    return;
                }

                GuiLogMessage(
                    "Authenticator verified.",
                    NotificationLevel.Info);

                ProgressChanged(85, 100);

                // ====================================================
                // REPLAY PROTECTION
                // ====================================================

                if (settings.EnableReplayProtection)
                {
                    // Use the validated authenticator timestamp.
                    // Include the service because this cache is static
                    // and shared by KerberosServer instances.
                    string replayKey =
                        $"{Username}|{ServiceName}|{authParts[1]}";

                    bool isReplay;

                    lock (ReplayCache)
                    {
                        // Add returns false if the key already exists.
                        isReplay = !ReplayCache.Add(replayKey);
                    }

                    if (isReplay)
                    {
                        Result = "Replay Attack Detected";

                        GuiLogMessage(
                            "Replay attack detected: this authenticator has already been used.",
                            NotificationLevel.Error);

                        return;
                    }

                    GuiLogMessage(
                        "Replay check passed: authenticator has not been used before.",
                        NotificationLevel.Info);
                }
                else
                {
                    GuiLogMessage(
                        "Replay protection disabled. Authenticator replay check skipped.",
                        NotificationLevel.Warning);
                }

                ProgressChanged(95, 100);

                // ====================================================
                // SUCCESS
                // ====================================================

                Result = "ACCESS GRANTED";

                GuiLogMessage(
                    "Kerberos authentication success.",
                    NotificationLevel.Info);

                ProgressChanged(100, 100);
            }
            catch (Exception ex)
            {
                Result = "Execution Error";

                GuiLogMessage(
                    ex.Message,
                    NotificationLevel.Error);
            }
        }

        // ============================================================
        // AES DECRYPTION
        // ============================================================

        private string DecryptAES(
            string cipherText,
            string keyString)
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
                    aes.CreateDecryptor(
                        aes.Key,
                        aes.IV);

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
        // RC4 DECRYPTION
        // ============================================================

        private string DecryptRC4(
            string cipherText,
            string key)
        {
            byte[] cipher =
                Convert.FromBase64String(cipherText);

            byte[] decrypted =
                RC4(cipher,
                    Encoding.UTF8.GetBytes(key));

            return Encoding.UTF8.GetString(decrypted);
        }

        // ============================================================
        // RC4 CORE
        // ============================================================

        private byte[] RC4(
            byte[] data,
            byte[] key)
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