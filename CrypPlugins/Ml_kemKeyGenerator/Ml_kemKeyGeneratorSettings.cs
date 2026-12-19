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

namespace CrypTool.Plugins.Ml_kemKeyGenerator
{
    // HOWTO: rename class (click name, press F2)
    public class Ml_kemKeyGeneratorSettings : ISettings
    {
        #region Private Variables

        private int someParameter = 0;

        #endregion

        #region TaskPane Settings

        /// <summary>
        /// HOWTO: This is an example for a setting entity shown in the settings pane on the right of the CT2 main window.
        /// This example setting uses a number field input, but there are many more input types available, see ControlType enumeration.
        /// </summary>
        private int ml_kemType = 0;
        [TaskPane("ML-KEM Algorithm", "Select the desired ML-KEM algorithm to use", null, 1, false, ControlType.ComboBox, new string[] { "ML-KEM-512", "ML-KEM-768", "ML-KEM-1024" })]
        public int ML_KEMType
        {
            get => ml_kemType;
            set
            {
                if (ml_kemType != value)
                {
                    ml_kemType = value;
                    OnPropertyChanged(nameof(ML_KEMType));
                }
            }
        }

        #endregion

        #region Events

        public event PropertyChangedEventHandler PropertyChanged;

        private void OnPropertyChanged(string propertyName)
        {
            EventsHelper.PropertyChanged(PropertyChanged, this, propertyName);
        }

        #endregion

        public void Initialize()
        {

        }
    }
}
