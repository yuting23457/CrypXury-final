using System;
using System.ComponentModel;
using CrypTool.PluginBase;

namespace CrypTool.Plugins.ML_DSA_verify    
{
    public class ML_DSA_SignSettings : ISettings
    {
        private string selectedMethod = "ml_dsa_44";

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
    }
}
