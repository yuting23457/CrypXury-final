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

namespace CrypTool.Plugins.AsconCXOF128
{
    public class AsconCXOF128Settings : ISettings
    {
        private int outputLength = 32;
        private int rounds = 12;

        [TaskPane("Output Length",
            "Length of XOF output (bytes)",
            null, 0, false,
            ControlType.NumericUpDown,
            ValidationType.RangeInteger, 1, 1024)]
        public int OutputLength
        {
            get => outputLength;
            set { outputLength = value; OnPropertyChanged("OutputLength"); }
        }

        [TaskPane("Rounds",
            "Permutation rounds",
            null, 1, false,
            ControlType.ComboBox,
            new string[] { "6", "12" })]
        public int Rounds
        {
            get => rounds;
            set { rounds = value; OnPropertyChanged("Rounds"); }
        }

        public event PropertyChangedEventHandler PropertyChanged;

        private void OnPropertyChanged(string name)
            => PropertyChanged?.Invoke(this,
                new PropertyChangedEventArgs(name));

        public void Initialize() { }
    }
}