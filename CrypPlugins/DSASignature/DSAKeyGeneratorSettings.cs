using System.ComponentModel;
using CrypTool.PluginBase;
using CrypTool.PluginBase.Attributes;

namespace DSAKeyGenerator
{
    public class DSAKeyGeneratorSettings : ISettings
    {
        #region Private Fields

        private bool _someSetting; 

        #endregion

        #region Public Properties

        [TaskPane("SomeSettingCaption", "SomeSettingTooltip", null, 1, false, ControlType.CheckBox)]
        public bool SomeSetting
        {
            get => _someSetting;
            set
            {
                if (_someSetting != value)
                {
                    _someSetting = value;
                    OnPropertyChanged(nameof(SomeSetting));
                }
            }
        }

        #endregion

        #region ISettings Implementation

        public event PropertyChangedEventHandler PropertyChanged;

        public void Initialize() {}

        protected virtual void OnPropertyChanged(string propertyName)
        {
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(propertyName));
        }
        #endregion
    }
}
