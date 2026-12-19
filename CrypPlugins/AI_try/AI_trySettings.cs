using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using System.ComponentModel;

namespace CrypTool.Plugins.AI_try
{
    public class AI_trySettings : ISettings
    {
        private bool _detailedMode = true;

        [TaskPane("Detailed Mode",
            "Enable detailed AI explanation",
            null,
            1,
            false,
            ControlType.CheckBox)]
        public bool DetailedMode
        {
            get => _detailedMode;
            set
            {
                if (_detailedMode != value)
                {
                    _detailedMode = value;
                    OnPropertyChanged(nameof(DetailedMode));
                }
            }
        }

        public event PropertyChangedEventHandler PropertyChanged;

        private void OnPropertyChanged(string propertyName)
        {
            EventsHelper.PropertyChanged(
                PropertyChanged,
                this,
                propertyName);
        }

        public void Initialize()
        {
        }
    }
}