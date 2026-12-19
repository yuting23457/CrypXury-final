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

namespace CrypTool.Plugins.PKIRA
{
    public class PKIRASettings : ISettings
    {
        private bool strictMode = true;

        private bool verifySignature = true;

        private bool checkIdentity = true;

        private DecisionMode decisionMode =
            DecisionMode.Automatic;

        private ManualDecision manualDecision =
            ManualDecision.Approve;

        [TaskPane(
            "Strict Mode",
            "Enable strict validation",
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

        [TaskPane(
            "Verify Signature",
            "Verify CSR signature",
            null,
            1,
            false,
            ControlType.CheckBox)]

        public bool VerifySignature
        {
            get => verifySignature;
            set
            {
                verifySignature = value;
                OnPropertyChanged("VerifySignature");
            }
        }

        [TaskPane(
            "Check Identity",
            "Check applicant identity",
            null,
            2,
            false,
            ControlType.CheckBox)]

        public bool CheckIdentity
        {
            get => checkIdentity;
            set
            {
                checkIdentity = value;
                OnPropertyChanged("CheckIdentity");
            }
        }

        [TaskPane(
            "Decision Mode",
            "Automatic or Manual approval",
            null,
            3,
            false,
            ControlType.ComboBox,
            new string[]
            {
                "Automatic",
                "Manual"
            })]

        public DecisionMode Mode
        {
            get => decisionMode;
            set
            {
                decisionMode = value;
                OnPropertyChanged("Mode");
            }
        }

        [TaskPane(
            "Manual Decision",
            "Approve or Reject",
            null,
            4,
            false,
            ControlType.ComboBox,
            new string[]
            {
                "Approve",
                "Reject"
            })]

        public ManualDecision Decision
        {
            get => manualDecision;
            set
            {
                manualDecision = value;
                OnPropertyChanged("Decision");
            }
        }

        public enum DecisionMode
        {
            Automatic,
            Manual
        }

        public enum ManualDecision
        {
            Approve,
            Reject
        }

        public event PropertyChangedEventHandler PropertyChanged;

        private void OnPropertyChanged(string n)
        {
            PropertyChanged?.Invoke(
                this,
                new PropertyChangedEventArgs(n));
        }

        public void Initialize()
        {

        }
    }
}