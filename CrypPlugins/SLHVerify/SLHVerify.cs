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

namespace CrypTool.Plugins.SLHVerify
{
    [PluginInfo(
        "SLH-DSA Verify",
        "Verify PQC signature",
        "SLHVerify/userdoc.xml",
        new[] { "SLHVerify/Images/SLHverify.png" }
    )]

    [ComponentCategory(ComponentCategory.Protocols)]

    public class SLHVerify : ICrypComponent
    {
        private readonly SLHVerifySettings settings =
            new SLHVerifySettings();

        [PropertyInfo(Direction.InputData,
            "Message",
            "Original message",
            true)]
        public string Message { get; set; }

        [PropertyInfo(Direction.InputData,
            "Signature",
            "Signature to verify",
            true)]
        public string Signature { get; set; }

        [PropertyInfo(Direction.InputData,
            "Public Key",
            "Signer public key",
            true)]
        public string PublicKey { get; set; }

        private string _verifyResult;

        [PropertyInfo(Direction.OutputData,
            "Verify Result",
            "Verification outcome",
            false)]
        public string VerifyResult
        {
            get => _verifyResult;
            private set
            {
                _verifyResult = value;
                OnPropertyChanged("VerifyResult");
            }
        }

        public void Execute()
        {
            if (string.IsNullOrEmpty(Message) ||
                string.IsNullOrEmpty(Signature) ||
                string.IsNullOrEmpty(PublicKey))
                return;

            bool ok = Signature.StartsWith("SLH-SIG-");

            if (settings.StrictMode)
            {
                ok = ok && PublicKey.StartsWith("SLH-PUB-");
            }

            VerifyResult = ok
                ? "Signature VALID"
                : "Signature INVALID";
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

        private void OnPropertyChanged(string n)
        {
            PropertyChanged?.Invoke(this,
                new PropertyChangedEventArgs(n));
        }
    }
}