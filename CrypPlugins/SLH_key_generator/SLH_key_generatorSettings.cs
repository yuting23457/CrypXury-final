using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using System.ComponentModel;

namespace CrypTool.Plugins.SLH_key_generator
{
    public class SLH_key_generatorSettings : ISettings
    {

        private bool _useDetailedFormat = true;
        private int _securityLevelIndex = 0;

        [TaskPane("Detailed Format", "Enable detailed key format for simulation", null, 1, false, ControlType.CheckBox)]
        public bool UseDetailedFormat
        {
            get => _useDetailedFormat;
            set
            {
                if (_useDetailedFormat != value)
                {
                    _useDetailedFormat = value;
                    OnPropertyChanged(nameof(UseDetailedFormat));
                }
            }
        }

        [TaskPane("Security Level", "Simulated security level ", null, 2, false, ControlType.ComboBox, new string[] {"128","192","256"} )]
        public int SecurityLevelIndex
        {
            get => _securityLevelIndex;
            set
            {
                

                if (_securityLevelIndex != value)
                {
                    _securityLevelIndex = value;
                    OnPropertyChanged(nameof(SecurityLevelIndex));
                }
            }
        }

        public event PropertyChangedEventHandler PropertyChanged;

        private void OnPropertyChanged(string propertyName)
        {
            EventsHelper.PropertyChanged(PropertyChanged, this, propertyName);
        }

        public void Initialize()
        {
        }
    }
}