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

namespace CrypTool.Plugins.PKIVerify
{
    public class PKIVerifySettings : ISettings
    {
        private string trustedIssuer = "CA Authority";
        private bool strictMode = true;
        private string requiredKeyUsage = "Digital Signature";
        private bool allowCaCertificate;

        [TaskPane("Trusted Issuer",
            "Expected certificate issuer",
            null, 0, false, ControlType.TextBox)]
        public string TrustedIssuer
        {
            get => trustedIssuer;
            set { trustedIssuer = value; OnPropertyChanged("TrustedIssuer"); }
        }

        [TaskPane("Strict Mode",
            "Enable strict validation",
            null, 1, false, ControlType.CheckBox)]
        public bool StrictMode
        {
            get => strictMode;
            set { strictMode = value; OnPropertyChanged("StrictMode"); }
        }

        [TaskPane("Required Key Usage",
            "Expected key usage text",
            null, 2, false, ControlType.TextBox)]
        public string RequiredKeyUsage
        {
            get => requiredKeyUsage;
            set
            {
                requiredKeyUsage = value;
                OnPropertyChanged("RequiredKeyUsage");
            }
        }

        [TaskPane("Allow CA Certificate",
            "Accept certificates marked with Basic Constraints CA=true",
            null, 3, false, ControlType.CheckBox)]
        public bool AllowCaCertificate
        {
            get => allowCaCertificate;
            set
            {
                allowCaCertificate = value;
                OnPropertyChanged("AllowCaCertificate");
            }
        }

        public event PropertyChangedEventHandler PropertyChanged;

        private void OnPropertyChanged(string n)
            => PropertyChanged?.Invoke(this,
                new PropertyChangedEventArgs(n));

        public void Initialize() { }
    }
}
