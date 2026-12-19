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
using System;
using System.ComponentModel;
using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;

namespace CrypTool.Plugins.ML_DSA
{
    // HOWTO: rename class (click name, press F2)
    public class ML_DSASettings : ISettings
    {
        #region Private variables

        private string selectedMethod = "ml_dsa_44";

        #endregion

        #region Settings Properties

        [TaskPane("ML-DSA Parameter Set", "Select the ML-DSA parameter set", null, 1, false, ControlType.ComboBox, new string[] { "ml_dsa_44", "ml_dsa_65", "ml_dsa_87" })]
        public string SelectedMethod
        {
            get => selectedMethod;
            set
            {
                if (selectedMethod != value)
                {
                    selectedMethod = value;
                    OnPropertyChanged(nameof(SelectedMethod));
                    HasChanges = true;
                }
            }
        }

        #endregion

        #region ISettings Members

        public bool HasChanges { get; set; }

        public void Initialize()
        {
            // You can initialize default settings here if needed
        }

        public event PropertyChangedEventHandler PropertyChanged;

        protected void OnPropertyChanged(string name)
        {
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
        }

        #endregion
    }
}
