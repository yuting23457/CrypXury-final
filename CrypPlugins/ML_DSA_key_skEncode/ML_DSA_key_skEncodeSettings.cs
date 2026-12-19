using System;
using System.ComponentModel;
using CrypTool.PluginBase;

namespace CrypTool.Plugins.ML_DSA_key_skEncode
{
    public class ML_DSA_key_skEncodeSettings : ISettings
    {
        private string _selectedMethod = "ml_dsa_44";

        [TaskPane("ML-DSA Method", "Select ML-DSA parameter set (44, 65, or 87).", null, 0, false, ControlType.ComboBox,
            new string[] { "ml_dsa_44", "ml_dsa_65", "ml_dsa_87" })]
        public string SelectedMethod
        {
            get => _selectedMethod;
            set
            {
                if (_selectedMethod != value)
                {
                    _selectedMethod = value;
                    OnPropertyChanged(nameof(SelectedMethod));
                }
            }
        }

        #region ISettings Members

        public void Initialize()
        {
            // Nothing to initialize here
        }

        public event PropertyChangedEventHandler PropertyChanged;

        private void OnPropertyChanged(string name)
        {
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
        }

        public void Dispose()
        {
            // Nothing to dispose here
        }

        #endregion
    }
}
