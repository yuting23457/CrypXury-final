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
using System.ComponentModel;

namespace CrypTool.Plugins.KerberosVisualizer
{
    public class KerberosVisualizerSettings : ISettings
    {
        // ============================================================
        // VARIABLES
        // ============================================================

        private int currentStep = 1;

        // ============================================================
        // CURRENT STEP
        // ============================================================

        [TaskPane(
            "Current Step",
            "Current Kerberos protocol step",
            null,
            0,
            false,
            ControlType.NumericUpDown,
            ValidationType.RangeInteger,
            1,
            6)]

        public int CurrentStep
        {
            get => currentStep;

            set
            {
                currentStep = value;

                OnPropertyChanged(
                    "CurrentStep");
            }
        }

        // ============================================================
        // EVENTS
        // ============================================================

        public event PropertyChangedEventHandler
            PropertyChanged;

        private void OnPropertyChanged(
            string name)
        {
            PropertyChanged?.Invoke(
                this,
                new PropertyChangedEventArgs(name));
        }

        // ============================================================
        // REQUIRED
        // ============================================================

        public void Initialize()
        {

        }
    }
}