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

namespace CrypTool.Plugins.SLHVerify
{
    public class SLHVerifySettings : ISettings
    {
        private bool strictMode = true;

        [TaskPane("Strict Verification",
            "Enable strict verification mode",
            null,
            0,
            false,
            ControlType.CheckBox)]
        public bool StrictMode
        {
            get => strictMode;
            set
            {
                strictMode = value;
                OnPropertyChanged("StrictMode");
            }
        }

        public event PropertyChangedEventHandler PropertyChanged;

        private void OnPropertyChanged(string n)
        {
            PropertyChanged?.Invoke(this,
                new PropertyChangedEventArgs(n));
        }

        public void Initialize() { }
    }
}