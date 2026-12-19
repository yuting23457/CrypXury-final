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

namespace CrypTool.Plugins.SLHSign
{
    [PluginInfo(
        "SLH-DSA Sign",
        "Generate PQC signature",
        "SLHSign/userdoc.xml",
        new[] { "SLHSign/Images/SLHsign.png" }
    )]

    [ComponentCategory(ComponentCategory.Protocols)]

    public class SLHSign : ICrypComponent
    {
        private readonly SLHSignSettings settings =
            new SLHSignSettings();

        [PropertyInfo(Direction.InputData,
            "Message",
            "Message to be signed",
            true)]
        public string Message { get; set; }

        [PropertyInfo(Direction.InputData,
            "Private Key",
            "SLH-DSA private key",
            true)]
        public string PrivateKey { get; set; }

        private string _signature;

        [PropertyInfo(Direction.OutputData,
            "Signature",
            "Generated signature",
            false)]
        public string Signature
        {
            get => _signature;
            private set
            {
                _signature = value;
                OnPropertyChanged("Signature");
            }
        }

        public void Execute()
        {
            if (string.IsNullOrEmpty(Message)
             || string.IsNullOrEmpty(PrivateKey))
                return;

            byte[] hash;

            if (settings.HashMode == "SHA2")
            {
                using (SHA256 sha = SHA256.Create())
                {
                    hash = sha.ComputeHash(
                        Encoding.UTF8.GetBytes(Message + PrivateKey));
                }
            }
            else
            {
                using (SHA512 sha = SHA512.Create())
                {
                    hash = sha.ComputeHash(
                        Encoding.UTF8.GetBytes(Message + PrivateKey));
                }
            }

            Signature =
                "SLH-SIG-" +
                BitConverter.ToString(hash).Replace("-", "");
        }

        public ISettings Settings => settings;
        public UserControl Presentation => null;

        public event StatusChangedEventHandler OnPluginStatusChanged;
        public event GuiLogNotificationEventHandler OnGuiLogNotificationOccured;
        public event PluginProgressChangedEventHandler OnPluginProgressChanged;
        public event PropertyChangedEventHandler PropertyChanged;

        public void Stop() { }
        public void Initialize() { }
        public void Dispose() { }
        public void PreExecution() { }
        public void PostExecution() { }

        private void OnPropertyChanged(string name)
        {
            PropertyChanged?.Invoke(this,
                new PropertyChangedEventArgs(name));
        }
    }
}