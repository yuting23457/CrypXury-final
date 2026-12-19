using System.ComponentModel;
using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;

namespace CrypTool.Plugins.ML_DSA_key_generator
{
    public class ML_DSA_key_generatorSettings : ISettings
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
            // Initialize default settings if needed
        }

        public event PropertyChangedEventHandler PropertyChanged;

        protected void OnPropertyChanged(string name)
        {
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
        }

        #endregion
    }
}
