using System.ComponentModel;
using CrypTool.PluginBase;

namespace CrypTool.Plugins.ML_DSA_sign
{
    public class ML_DSA_signSettings : ISettings
    {
        private string _selectedParameter = "ml_dsa_44";

        [TaskPane("ML-DSA Parameter Set",
                  "Select ML-DSA parameter (44/65/87)",
                  null, 1, false, ControlType.ComboBox,
                  new[] { "ml_dsa_44", "ml_dsa_65", "ml_dsa_87" })]
        public string SelectedParameter
        {
            get => _selectedParameter;
            set
            {
                if (_selectedParameter != value)
                {
                    _selectedParameter = value;
                    OnPropertyChanged(nameof(SelectedParameter));
                }
            }
        }

        #region INotifyPropertyChanged Members
        public event PropertyChangedEventHandler PropertyChanged;
        private void OnPropertyChanged(string name)
        {
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
        }
        #endregion

        #region ISettings Members
        public void Initialize()
        {
        }

        public void Dispose()
        {
        }
        #endregion
    }
}
