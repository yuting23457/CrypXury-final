
using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using System.ComponentModel;

namespace CrypTool.Plugins.SLH_verify
{
    public class SLH_verifySettings : ISettings
    {
        private bool _strictMode = true;
        private int _hashModeIndex = 0;
        private int _securityLevelIndex = 0;

        [TaskPane("Strict Mode", "Enable stricter check", null, 1, false, ControlType.CheckBox)]
        public bool StrictMode
        {
            get => _strictMode;
            set
            {
                if (_strictMode != value)
                {
                    _strictMode = value;
                    OnPropertyChanged(nameof(StrictMode));
                }
            }
        }

        [TaskPane("Hash Mode", "Select expected hash mode", null, 2, false, ControlType.ComboBox, new string[] { "SHA2", "SHAKE" })]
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

        [TaskPane("Security Level", "Select expected security level", null, 3, false, ControlType.ComboBox, new string[] { "128", "192", "256" })]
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