
using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using System.ComponentModel;

namespace CrypTool.Plugins.SLH_sign
{
    public class SLH_signSettings : ISettings
    {   
        private bool _useDetailedFormat = true;
        private int _hashModeIndex = 0;

        [TaskPane("Detailed Format", "Enable detailed signature format ", null, 1, false, ControlType.CheckBox)]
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

        [TaskPane("Hash Mode", "Select simulated hash mode", null, 2, false, ControlType.ComboBox, new string[] {"SHA2","SHAKE"})]
        public int HashModeIndex
        {
            get => _hashModeIndex;
            set
            {
                if (_hashModeIndex != value)
                {
                    _hashModeIndex = value;
                    OnPropertyChanged(nameof(HashModeIndex));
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