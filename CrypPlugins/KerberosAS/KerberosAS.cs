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
using System.Security.Cryptography;
using System.Text;
using System.Windows.Controls;

namespace CrypTool.Plugins.KerberosAS
{
    [Author("CrypXury", "CrypXury", "CrypXury", "https://cryptool.org")]
    [PluginInfo(
        "Kerberos Authentication Server",
        "Kerberos AS simulation component",
        "KerberosAS/userdoc.xml",
        new[] { "KerberosAS/images/KerberosAS.png" }
    )]
    [ComponentCategory(ComponentCategory.Protocols)]

    public class KerberosAS : ICrypComponent
    {
        // ============================================================
        // SETTINGS
        // ============================================================

        private readonly KerberosASSettings settings =
            new KerberosASSettings();

        public ISettings Settings => settings;

        // ============================================================
        // INPUTS
        // ============================================================

        private string username;
        private string password;
        private string serviceName;

        [PropertyInfo(
            Direction.InputData,
            "Username",
            "Client username",
            true)]
        public string Username
        {
            get => username;
            set => username = value;
        }

        [PropertyInfo(
            Direction.InputData,
            "Password",
            "Client password",
            true)]
        public string Password
        {
            get => password;
            set => password = value;
        }

        [PropertyInfo(
            Direction.InputData,
            "Service Name",
            "Requested service",
            true)]
        public string ServiceName
        {
            get => serviceName;
            set => serviceName = value;
        }

        // ============================================================
        // OUTPUTS
        // ============================================================

        private string encryptedTGT;
        private string sessionKey;
        private string tgtPlain;
        private string status;

        [PropertyInfo(
            Direction.OutputData,
            "Encrypted TGT",
            "AES encrypted TGT",
            false)]
        public string EncryptedTGT
        {
            get => encryptedTGT;
            set
            {
                encryptedTGT = value;
                OnPropertyChanged("EncryptedTGT");
            }
        }

        [PropertyInfo(
            Direction.OutputData,
            "Session Key",
            "Generated session key",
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
            "TGT Plaintext",
            "Original TGT",
            false)]
        public string TGTPlain
        {
            get => tgtPlain;
            set
            {
                tgtPlain = value;
                OnPropertyChanged("TGTPlain");
            }
        }

        [PropertyInfo(
            Direction.OutputData,
            "Status",
            "Authentication status",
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

                if (string.IsNullOrWhiteSpace(Username) ||
                    string.IsNullOrWhiteSpace(Password) ||
                    string.IsNullOrWhiteSpace(ServiceName))
                {
                    Status = "Missing Input";

                    GuiLogMessage(
                        "Username / Password / Service missing.",
                        NotificationLevel.Error);

                    return;
                }

                ProgressChanged(10, 100);

                // ====================================================
                // VERIFY USER
                // ====================================================

                bool authenticated =
                    VerifyUser(Username, Password);

                if (!authenticated)
                {
                    Status = "Authentication Failed";

                    GuiLogMessage(
                        "Invalid username or password.",
                        NotificationLevel.Error);

                    return;
                }

                GuiLogMessage(
                    "User authentication success.",
                    NotificationLevel.Info);

                ProgressChanged(30, 100);

                // ====================================================
                // GENERATE SESSION KEY
                // ====================================================

                SessionKey = GenerateSessionKey();

                GuiLogMessage(
                    "Session key generated.",
                    NotificationLevel.Info);

                ProgressChanged(50, 100);

                // ====================================================
                // GENERATE TIMESTAMP
                // ====================================================

                DateTime issueTime =
                    DateTime.UtcNow;

                string timestamp =
                    issueTime.ToString(
                        "yyyyMMddHHmmss");

                // ====================================================
                // LIFETIME
                // ====================================================

                int lifetime =
                    settings.TicketLifetime;

                // ====================================================
                // BUILD TGT
                // ====================================================

                /*
                 * Format:
                 *
                 * username|
                 * service|
                 * timestamp|
                 * sessionkey|
                 * issuetime|
                 * lifetime
                 */

                TGTPlain =
                    $"{Username}|" +
                    $"{ServiceName}|" +
                    $"{timestamp}|" +
                    $"{SessionKey}|" +
                    $"{issueTime.ToString("O")}|" +
                    $"{lifetime}";

                GuiLogMessage(
                    $"Ticket lifetime = {lifetime} seconds",
                    NotificationLevel.Info);

                GuiLogMessage(
                    "TGT generated.",
                    NotificationLevel.Info);

                ProgressChanged(70, 100);

                // ====================================================
                // ENCRYPT TGT
                // ====================================================

                if (settings.EncryptionAlgorithm ==
                    KerberosASSettings.EncryptionMode.AES)
                {
                    EncryptedTGT =
                        EncryptAES(TGTPlain, settings.MasterKey);

                    GuiLogMessage(
                        "AES encryption complete.",
                        NotificationLevel.Info);
                }
                else
                {
                    EncryptedTGT =
                        EncryptRC4(TGTPlain, settings.MasterKey);

                    GuiLogMessage(
                        "RC4 encryption complete.",
                        NotificationLevel.Info);
                }

                ProgressChanged(90, 100);

                // ====================================================
                // FINISH
                // ====================================================

                Status = "AS Authentication Success";

                GuiLogMessage(
                    "Kerberos AS execution complete.",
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
        // VERIFY USER
        // ============================================================

        private bool VerifyUser(string user, string pass)
        {
            return
                user == settings.ValidUsername &&
                pass == settings.ValidPassword;
        }

        // ============================================================
        // GENERATE SESSION KEY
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

        // ============================================================
        // RC4 ENCRYPTION
        // ============================================================

        private string EncryptRC4(string plainText, string key)
        {
            byte[] data =
                Encoding.UTF8.GetBytes(plainText);

            byte[] encrypted =
                RC4(data, Encoding.UTF8.GetBytes(key));

            return Convert.ToBase64String(encrypted);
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

        public event StatusChangedEventHandler OnPluginStatusChanged;

        public event GuiLogNotificationEventHandler
            OnGuiLogNotificationOccured;

        public event PluginProgressChangedEventHandler
            OnPluginProgressChanged;

        public event PropertyChangedEventHandler PropertyChanged;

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