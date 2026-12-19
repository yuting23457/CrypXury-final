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

namespace CrypTool.Plugins.PKICSR
{
    public class PKICSRSettings : ISettings
    {
        private SignatureAlgorithm algorithm =
            SignatureAlgorithm.SHA256_RSA;

        [TaskPane(
            "Signature Algorithm",
            "CSR signature algorithm",
            null,
            0,
            false,
            ControlType.ComboBox,
            new string[]
            {
                "SHA256withRSA",
                "SHA384withRSA",
                "SHA512withRSA",
                "ECDSAwithSHA256",
                "ML-DSA"
            })]

        public SignatureAlgorithm Algorithm
        {
            get => algorithm;
            set
            {
                algorithm = value;
                OnPropertyChanged("Algorithm");
            }
        }

        public enum SignatureAlgorithm
        {
            SHA256_RSA,
            SHA384_RSA,
            SHA512_RSA,
            ECDSA_SHA256,
            ML_DSA
        }

        public event PropertyChangedEventHandler PropertyChanged;

        private void OnPropertyChanged(string name)
        {
            PropertyChanged?.Invoke(
                this,
                new PropertyChangedEventArgs(name));
        }

        public void Initialize()
        {

        }
    }
}