using CrypTool.PluginBase;
using System.ComponentModel;

namespace CrypTool.Plugins.PKIAdventure
{
    public sealed class PKIAdventureSettings : ISettings
    {
        private bool enableAnimations = true;

        [TaskPane(
            "Enable Animations",
            "Enable short educational transition animations.",
            null,
            0,
            false,
            ControlType.CheckBox)]
        public bool EnableAnimations
        {
            get { return enableAnimations; }
            set
            {
                if (enableAnimations == value)
                {
                    return;
                }

                enableAnimations = value;
                OnPropertyChanged("EnableAnimations");
            }
        }

        public void Initialize()
        {
        }

        public event PropertyChangedEventHandler PropertyChanged;

        private void OnPropertyChanged(string propertyName)
        {
            PropertyChangedEventHandler handler = PropertyChanged;
            if (handler != null)
            {
                handler(this, new PropertyChangedEventArgs(propertyName));
            }
        }
    }
}
