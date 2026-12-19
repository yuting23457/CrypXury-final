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

        [TaskPane("User Name",
            "Owner of the key",
            null, 0, false, ControlType.TextBox)]
        public string UserName
        {
            get => userName;
            set { userName = value; OnPropertyChanged("UserName"); }
        }

        [TaskPane("Email",
            "User email",
            null, 1, false, ControlType.TextBox)]
        public string Email
        {
            get => email;
            set { email = value; OnPropertyChanged("Email"); }
        }

        public event PropertyChangedEventHandler PropertyChanged;

        private void OnPropertyChanged(string n)
            => PropertyChanged?.Invoke(this,
                new PropertyChangedEventArgs(n));

        public void Initialize() { }
    }
}