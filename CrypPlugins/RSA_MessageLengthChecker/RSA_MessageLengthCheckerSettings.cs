using System;
using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;

namespace CrypTool.Plugins.RSA_MessageLengthChecker
{
    public class RSA_MessageLengthCheckerSettings : ISettings
    {
        private string selectedHash = "SHA-256";
        private bool showDetail = true;

        [TaskPane("Hash Algorithm", "Select the hash algorithm used in OAEP.", null, 1, false, ControlType.ComboBox,
            new string[] { "SHA-1", "SHA-256", "SHA-512" })]
        public string SelectedHash
        {
            get { return selectedHash; }
            set
            {
                if (selectedHash != value)
                {
                    selectedHash = value;
                    OnPropertyChanged("SelectedHash");
                }
            }
        }

        [TaskPane("Show Detail", "Display detailed result with key size and max message length.", null, 2, false, ControlType.CheckBox)]
        public bool ShowDetail
        {
            get { return showDetail; }
            set
            {
                if (showDetail != value)
                {
                    showDetail = value;
                    OnPropertyChanged("ShowDetail");
                }
            }
        }

        public event System.ComponentModel.PropertyChangedEventHandler PropertyChanged;
        public void Initialize()
        {

        }

        private void OnPropertyChanged(string name)
        {
            PropertyChanged?.Invoke(this, new System.ComponentModel.PropertyChangedEventArgs(name));
        }
    }
}
