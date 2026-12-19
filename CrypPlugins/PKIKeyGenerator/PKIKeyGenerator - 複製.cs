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

namespace CrypTool.Plugins.PKIKeyGenerator
{
    [PluginInfo(
        "PKI Key Generator",
        "Generate user-bound keypair",
        "PKIKeyGenerator/userdoc.xml",
        new[] { "PKIKeyGenerator/images/PKIkeygem.png" }
    )]

    [ComponentCategory(ComponentCategory.Protocols)]

    public class PKIKeyGenerator : ICrypComponent
    {
        private readonly PKIKeyGeneratorSettings settings =
            new PKIKeyGeneratorSettings();

        private string _publicKey;
        private string _privateKey;

        [PropertyInfo(Direction.OutputData,
            "Public Key",
            "Generated public key",
            false)]
        public string PublicKey
        {
            get => _publicKey;
            private set { _publicKey = value; OnPropertyChanged("PublicKey"); }
        }

        [PropertyInfo(Direction.OutputData,
            "Private Key",
            "Generated private key",
            false)]
        public string PrivateKey
        {
            get => _privateKey;
            private set { _privateKey = value; OnPropertyChanged("PrivateKey"); }
        }

        public void Execute()
        {
            PublicKey =
                $"PKI-PUB[{settings.UserName}]::{Guid.NewGuid()}";

            PrivateKey =
                $"PKI-PRIV[{settings.UserName}]::{Guid.NewGuid()}";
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
            => PropertyChanged?.Invoke(this,
                new PropertyChangedEventArgs(n));
    }
}