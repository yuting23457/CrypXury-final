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

namespace CrypTool.Plugins.PKIIdentityVisualizer
{
    public class PKIIdentityVisualizerSettings : ISettings
    {
        private IdentityType identityType =
            IdentityType.StudentID;

        private VerificationMode verificationMode =
            VerificationMode.Manual;

        [TaskPane(
            "Identity Type",
            "Identity document type",
            null,
            0,
            false,
            ControlType.ComboBox,
            new string[]
            {
                "Student ID",
                "National ID",
                "Passport"
            })]

        public IdentityType IdentityDocumentType
        {
            get => identityType;
            set
            {
                identityType = value;
                OnPropertyChanged("IdentityDocumentType");
            }
        }

        [TaskPane(
            "Verification Mode",
            "Automatic identity check or manual identity inspection",
            null,
            1,
            false,
            ControlType.ComboBox,
            new string[]
            {
                "Automatic",
                "Manual"
            })]

        public VerificationMode Mode
        {
            get => verificationMode;
            set
            {
                verificationMode = value;
                OnPropertyChanged("Mode");
            }
        }

        public enum IdentityType
        {
            StudentID,
            NationalID,
            Passport
        }

        public enum VerificationMode
        {
            Automatic,
            Manual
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
