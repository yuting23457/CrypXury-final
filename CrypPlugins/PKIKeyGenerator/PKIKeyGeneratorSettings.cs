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

namespace CrypTool.Plugins.PKIKeyGenerator
{
    public class PKIKeyGeneratorSettings : ISettings
    {
        private string userName = "Alice";
        private string email = "alice@example.com";
        private string organization = "NTCU";
        private string department = "CSIE";
        private string country = "TW";

        private KeyAlgorithm algorithm =
            KeyAlgorithm.RSA;

        private KeyParameter parameter =
            KeyParameter.RSA_2048;

        [TaskPane("User Name",
            "Owner of the key",
            null, 0, false,
            ControlType.TextBox)]
        public string UserName
        {
            get => userName;
            set
            {
                userName = value;
                OnPropertyChanged("UserName");
            }
        }

        [TaskPane("Email",
            "User email",
            null, 1, false,
            ControlType.TextBox)]
        public string Email
        {
            get => email;
            set
            {
                email = value;
                OnPropertyChanged("Email");
            }
        }

        [TaskPane("Organization",
            "Organization",
            null, 2, false,
            ControlType.TextBox)]
        public string Organization
        {
            get => organization;
            set
            {
                organization = value;
                OnPropertyChanged("Organization");
            }
        }

        [TaskPane("Department",
            "Department / OU",
            null, 3, false,
            ControlType.TextBox)]
        public string Department
        {
            get => department;
            set
            {
                department = value;
                OnPropertyChanged("Department");
            }
        }

        [TaskPane("Country",
            "Country Code",
            null, 4, false,
            ControlType.TextBox)]
        public string Country
        {
            get => country;
            set
            {
                country = value;
                OnPropertyChanged("Country");
            }
        }

        [TaskPane(
            "Algorithm",
            "Key generation algorithm",
            null,
            5,
            false,
            ControlType.ComboBox,
            new string[]
            {
                "RSA",
                "ECDSA",
                "ML-DSA"
            })]

        public KeyAlgorithm Algorithm
        {
            get => algorithm;
            set
            {
                algorithm = value;
                OnPropertyChanged("Algorithm");
            }
        }

        [TaskPane(
            "Parameter",
            "Algorithm parameter",
            null,
            6,
            false,
            ControlType.ComboBox,
            new string[]
            {
                "RSA-2048",
                "RSA-3072",
                "RSA-4096",

                "ECDSA-P256",
                "ECDSA-P384",
                "ECDSA-P521",

                "ML-DSA-44",
                "ML-DSA-65",
                "ML-DSA-87"
            })]

        public KeyParameter Parameter
        {
            get => parameter;
            set
            {
                parameter = value;
                OnPropertyChanged("Parameter");
            }
        }

        public enum KeyAlgorithm
        {
            RSA,
            ECDSA,
            ML_DSA
        }

        public enum KeyParameter
        {
            RSA_2048,
            RSA_3072,
            RSA_4096,

            ECDSA_P256,
            ECDSA_P384,
            ECDSA_P521,

            ML_DSA_44,
            ML_DSA_65,
            ML_DSA_87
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